import { isAllowedLayerUrl, resolveGeoJSONUrl } from './layerUrl';

describe('layer addresses', () => {
  const origin = window.location.origin;

  beforeEach(() => {
    window.__grafana_public_path__ = `${origin}/public/`;
  });

  describe('isAllowedLayerUrl', () => {
    it.each([
      'https://tile.openstreetmap.org/1/2/3.png',
      `//example.com/logout`,
      'mapbox://styles/mapbox/streets-v12',
      `${origin}/public/maps/countries.geojson`,
      '/public/maps/countries.geojson',
    ])('allows %s', (url) => {
      expect(isAllowedLayerUrl(url)).toBe(true);
    });

    it.each([
      undefined,
      '',
      '/logout',
      `${origin}/logout`,
      `//${window.location.host}/logout`,
      '/profile/switch-org/2',
      '/public/../logout',
      '/public/%2e%2e/logout',
      '/public/..%2flogout',
      '/public/..%5Clogout',
      '/publicity',
      'http://[invalid',
    ])('refuses %s', (url) => {
      expect(isAllowedLayerUrl(url)).toBe(false);
    });

    it('refuses this origin when the public path is served from a CDN', () => {
      window.__grafana_public_path__ = 'https://cdn.example.com/grafana/public/';
      expect(isAllowedLayerUrl(`${origin}/public/maps/countries.geojson`)).toBe(false);
      expect(isAllowedLayerUrl('https://cdn.example.com/grafana/public/maps/countries.geojson')).toBe(true);
    });
  });

  describe('resolveGeoJSONUrl', () => {
    it('reads relative files from the public folder', () => {
      expect(resolveGeoJSONUrl('public/maps/countries.geojson')).toBe(`${origin}/public/maps/countries.geojson`);
      expect(resolveGeoJSONUrl('maps/countries.geojson')).toBe(`${origin}/public/maps/countries.geojson`);
    });

    it('keeps external absolute addresses', () => {
      expect(resolveGeoJSONUrl('https://example.com/borders.geojson')).toBe('https://example.com/borders.geojson');
    });

    it.each(['../logout', '../../logout', 'public/../../logout', '%2e%2e/logout', `${origin}/logout`])(
      'refuses %s',
      (src) => {
        expect(resolveGeoJSONUrl(src)).toBeUndefined();
      }
    );

    it('keeps site-root paths inside the public folder', () => {
      expect(new URL(resolveGeoJSONUrl('/logout')!).pathname).toBe('/public/logout');
    });
  });
});
