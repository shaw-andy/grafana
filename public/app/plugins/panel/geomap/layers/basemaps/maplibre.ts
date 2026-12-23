import LayerGroup from 'ol/layer/Group';
import { apply } from 'ol-mapbox-style';

import { type MapLayerRegistryItem } from '@grafana/data';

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
function resolveMaplibreConfig(config: Partial<MaplibreConfig> = {}): MaplibreConfig {
  return { ...config, url: config.url || defaultMaplibreConfig.url };
}

function isMapboxHost(url: URL): boolean {
  return url.protocol === 'https:' && (url.hostname === 'mapbox.com' || url.hostname.endsWith('.mapbox.com'));
}

function parseUrl(url: string): URL | undefined {
  try {
    return new URL(url);
  } catch {
    return undefined;
  }
}

function isMapboxStyleUrl(url: string): boolean {
  if (url.startsWith('mapbox://')) {
    return true;
  }
  const parsed = parseUrl(url);
  return parsed !== undefined && isMapboxHost(parsed);
}

/**
 * Mapbox tokens that ol-mapbox-style may append to requests for a Mapbox style: the panel token, or, when
 * none is set, the last query parameter of the style URL (the loader treats that parameter as the token).
 */
function getMapboxTokens(cfg: MaplibreConfig): string[] {
  if (!isMapboxStyleUrl(cfg.url)) {
    return [];
  }
  if (cfg.accessToken) {
    return [cfg.accessToken];
  }
  const params = [...(parseUrl(cfg.url)?.searchParams.values() ?? [])];
  const last = params[params.length - 1];
  return last ? [last] : [];
}

/**
 * ol-mapbox-style appends the access token to every source, TileJSON and tile URL in a style, whatever
 * its host. Anyone who controls the style could otherwise point a source at their own server and collect
 * the token, so strip it from every request that is not going to Mapbox.
 */
function createMapboxTokenGuard(tokens: string[]) {
  return (requestUrl: string): string | Response | undefined => {
    let url: URL;
    try {
      url = new URL(requestUrl, window.location.href);
    } catch {
      return tokens.some((token) => requestUrl.includes(token)) ? Response.error() : undefined;
    }
    if (isMapboxHost(url)) {
      return undefined;
    }
    const leakedKeys = [...url.searchParams].filter(([, value]) => tokens.includes(value)).map(([key]) => key);
    if (leakedKeys.length === 0) {
      return undefined;
    }
    for (const key of leakedKeys) {
      url.searchParams.delete(key);
    }
    return url.href;
  };
}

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
      const layerOpacity = options.opacity ?? 1;
      const noRepeat = options.noRepeat ?? false;
      const tokens = getMapboxTokens(cfg);
      // The panel token is only meant for Mapbox styles; other style hosts never get it.
      const applyOptions = {
        accessToken: isMapboxStyleUrl(cfg.url) ? cfg.accessToken : undefined,
        transformRequest: tokens.length > 0 ? createMapboxTokenGuard(tokens) : undefined,
      };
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
        try {
          const res = await fetch(cfg.url);
          if (!res.ok) {
            console.warn(`Failed to load MapLibre style from ${cfg.url}: ${res.status} ${res.statusText}`);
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

          await apply(layer, style, { ...applyOptions, styleUrl: cfg.url });
          applyNoRepeat();
        } catch (error) {
          console.warn('Failed to parse or apply MapLibre style JSON:', error);
          // Try fallback approach
          await tryFallbackApply();
        }
      };

      const tryFallbackApply = async () => {
        try {
          await apply(layer, cfg.url, applyOptions);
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
