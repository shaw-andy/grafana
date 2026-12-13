import { getCenter } from 'ol/extent';
import { type Geometry, Point } from 'ol/geom';

import { type DataFrame, type Field, FieldType, type KeyValue, toDataFrame } from '@grafana/data';

import { frameFromGeoJSON } from '../format/geojson';
import { pointFieldFromLonLat, pointFieldFromGeohash } from '../format/utils';

import { loadWorldmapPoints } from './worldmap';

export interface PlacenameInfo {
  point: () => Point | undefined; // lon, lat (WGS84)
  geometry: () => Geometry | undefined;
  frame?: DataFrame;
  index?: number;
}

export interface Gazetteer {
  path: string;
  error?: string;
  find: (key: string) => PlacenameInfo | undefined;
  examples: (count: number) => string[];
  frame?: () => DataFrame;
  count?: number;
}

// Without knowing the datatype pick a good lookup function
function loadGazetteer(path: string, data: any): Gazetteer {
  // try loading geojson
  let frame: DataFrame | undefined = undefined;

  if (Array.isArray(data)) {
    const first = data[0];
    // Check for legacy worldmap syntax
    if (first.latitude && first.longitude && (first.key || first.keys)) {
      return loadWorldmapPoints(path, data);
    }
  } else {
    if (Array.isArray(data?.features) && data?.type === 'FeatureCollection') {
      frame = frameFromGeoJSON(data);
    }
  }

  if (!frame) {
    try {
      frame = toDataFrame(data);
    } catch (ex) {
      return {
        path,
        error: `${ex}`,
        find: (k) => undefined,
        examples: (v) => [],
      };
    }
  }

  return frameAsGazetter(frame, { path });
}

export function frameAsGazetter(frame: DataFrame, opts: { path: string; keys?: string[] }): Gazetteer {
  const keys: Field[] = [];
  let geo: Field<Geometry | undefined> | undefined = undefined;
  let lat: Field | undefined = undefined;
  let lng: Field | undefined = undefined;
  let geohash: Field | undefined = undefined;
  let firstString: Field | undefined = undefined;
  for (const f of frame.fields) {
    if (f.type === FieldType.geo) {
      geo = f;
    }
    if (!firstString && f.type === FieldType.string) {
      firstString = f;
    }
    if (f.name) {
      if (opts.keys && opts.keys.includes(f.name)) {
        keys.push(f);
      }

      const name = f.name.toUpperCase();
      switch (name) {
        case 'LAT':
        case 'LATITUTE':
          lat = f;
          break;

        case 'LON':
        case 'LNG':
        case 'LONG':
        case 'LONGITUE':
          lng = f;
          break;

        case 'GEOHASH':
          geohash = f;
          break;

        case 'ID':
        case 'UID':
        case 'KEY':
        case 'CODE':
          if (!opts.keys) {
            keys.push(f);
          }
          break;

        default: {
          if (!opts.keys) {
            if (name.endsWith('_ID') || name.endsWith('_CODE')) {
              keys.push(f);
            }
          }
        }
      }
    }
  }

  // Use the first string field
  if (!keys.length && firstString) {
    keys.push(firstString);
  }

  let isPoint = false;

  // Create a geo field from lat+lng
  if (!geo) {
    if (geohash) {
      geo = pointFieldFromGeohash(geohash);
      isPoint = true;
    } else if (lat && lng) {
      geo = pointFieldFromLonLat(lng, lat);
      isPoint = true;
    }
  } else {
    isPoint = geo.values[0]?.getType() === 'Point';
  }

  const lookup = new Map<string, number>();
  keys.forEach((f) => {
    f.values.forEach((k, idx) => {
      const str = `${k}`;
      lookup.set(str.toUpperCase(), idx);
      lookup.set(str, idx);
    });
  });

  return {
    path: opts.path,
    find: (k) => {
      const index = lookup.get(k);
      if (index != null) {
        const g = geo?.values[index];
        return {
          frame,
          index,
          point: () => {
            if (!g || isPoint) {
              return g as Point;
            }
            return new Point(getCenter(g.getExtent()));
          },
          geometry: () => g,
        };
      }
      return undefined;
    },
    examples: (v) => {
      const ex: string[] = [];
      for (let k of lookup.keys()) {
        ex.push(k);
        if (ex.length > v) {
          break;
        }
      }
      return ex;
    },
    frame: () => frame,
    count: frame.length,
  };
}

const registry: KeyValue<Gazetteer> = {};

function getBuildPath(): string {
  return window.__grafana_build_path__ ?? 'public/build/';
}

export const GAZETTEER_OPTIONS = {
  countries: {
    label: 'Countries',
    description: 'Lookup countries by name, two letter code, or three letter code',
    get path() {
      return `${getBuildPath()}gazetteer/countries.json`;
    },
  },
  usaStates: {
    label: 'USA States',
    description: 'Lookup states by name or 2-letter code',
    get path() {
      return `${getBuildPath()}gazetteer/usa-states.json`;
    },
  },
  airports: {
    label: 'Airports',
    description: 'Lookup airports by id or code',
    get path() {
      return `${getBuildPath()}gazetteer/airports.geojson`;
    },
  },
};

const LEGACY_GAZETTEER_PREFIX = 'public/gazetteer/';
const GAZETTEER_FILE_NAME = /^[A-Za-z0-9_-][A-Za-z0-9_.-]*$/;

interface ResolvedGazetteerURL {
  url: string;
  credentials: RequestCredentials;
}

function hasDotSegment(path: string): boolean {
  const pathOnly = path.split(/[?#]/)[0];
  return pathOnly.split(/[\/\\]/).some((segment) => {
    let decoded = segment;
    try {
      decoded = decodeURIComponent(segment);
    } catch {
      return true;
    }
    return decoded === '.' || decoded === '..';
  });
}

/**
 * Gazetteer paths come from saved dashboard JSON, so they are only fetched when they point at a
 * file in the bundled gazetteer folder or at an explicit external http(s) URL. Any other path on
 * this Grafana server (e.g. /logout) would otherwise be requested with the viewer's session.
 */
function resolveGazetteerURL(path: string): ResolvedGazetteerURL | undefined {
  if (hasDotSegment(path)) {
    return undefined;
  }

  const buildPath = getBuildPath();
  const isLegacy = path.startsWith(LEGACY_GAZETTEER_PREFIX);
  const raw = isLegacy ? `${buildPath}gazetteer/${path.slice(LEGACY_GAZETTEER_PREFIX.length)}` : path;

  let url: URL;
  let builtinDir: URL;
  try {
    url = new URL(raw, window.location.href);
    builtinDir = new URL(`${buildPath}gazetteer/`, window.location.href);
  } catch {
    return undefined;
  }

  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return undefined;
  }

  if (url.origin === builtinDir.origin && url.pathname.startsWith(builtinDir.pathname)) {
    const fileName = url.pathname.slice(builtinDir.pathname.length);
    if (GAZETTEER_FILE_NAME.test(fileName)) {
      return { url: `${buildPath}gazetteer/${fileName}`, credentials: 'same-origin' };
    }
    return undefined;
  }

  if (/^https?:\/\//i.test(raw) && url.origin !== window.location.origin) {
    return { url: url.href, credentials: 'omit' };
  }

  return undefined;
}

/**
 * Given a path to a file return a cached lookup function
 */
export async function getGazetteer(path?: string): Promise<Gazetteer> {
  // When not specified, use the default path
  if (!path) {
    path = GAZETTEER_OPTIONS.countries.path;
  }

  const resolved = resolveGazetteerURL(path);
  if (!resolved) {
    return {
      path,
      error: 'Gazetteer must be a built-in gazetteer or an external http(s) URL',
      find: (k) => undefined,
      examples: (v) => [],
    };
  }
  path = resolved.url;

  let lookup = registry[path];
  if (!lookup) {
    try {
      // block the async function
      const response = await fetch(path, { credentials: resolved.credentials });
      const data = await response.json();
      lookup = loadGazetteer(path, data);
    } catch (err) {
      console.warn('Error loading placename lookup', path, err);
      lookup = {
        path,
        error: 'Error loading URL',
        find: (k) => undefined,
        examples: (v) => [],
      };
    }
    registry[path] = lookup;
  }
  return lookup;
}
