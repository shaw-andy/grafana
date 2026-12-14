import { isAllowedTileUrlTemplate, resolveGeoJSONUrl, resolveMapLayerUrl } from './mapUrl';

describe('map layer addresses', () => {
  const origin = window.location.origin;

  beforeEach(() => {
    window.history.pushState({}, '', '/d/uid/slug');
    window.__grafana_public_path__ = '/public/';
  });

  it('keeps external http(s) addresses', () => {
    expect(resolveMapLayerUrl('https://example.com/borders.geojson')).toBe('https://example.com/borders.geojson');
    expect(resolveMapLayerUrl('http://example.com/a.json')).toBe('http://example.com/a.json');
  });

  it.each([
    [`${origin}/logout`],
    [`${origin.toUpperCase()}/logout`],
    [`  ${origin}/profile/switch-org/1`],
    ['javascript:alert(1)'],
    ['data:application/json,{}'],
    ['../logout'],
  ])('refuses %s', (url) => {
    expect(resolveMapLayerUrl(url)).toBeUndefined();
  });

  it('resolves bundled GeoJSON files below the public path', () => {
    expect(resolveGeoJSONUrl('public/maps/countries.geojson')).toBe(`${origin}/public/maps/countries.geojson`);
    expect(resolveGeoJSONUrl('gazetteer/airports.geojson')).toBe(`${origin}/public/gazetteer/airports.geojson`);
  });

  it.each([
    ['../logout'],
    ['public/maps/../../logout'],
    ['public/maps/%2e%2e/%2e%2e/logout'],
    ['public/maps/%2E%2E/%2E%2E/logout'],
    ['public/maps/.\t./.\n./logout'],
    ['public/maps/..\\..\\logout'],
    [`${origin}/logout`],
    [''],
  ])('refuses the GeoJSON address %j', (url) => {
    expect(resolveGeoJSONUrl(url)).toBeUndefined();
  });

  it('allows tile templates whose placeholders stay in the path', () => {
    expect(isAllowedTileUrlTemplate('https://{a-c}.tile.example.com/{z}/{x}/{y}.png')).toBe(true);
    expect(isAllowedTileUrlTemplate('https://tiles.example.com/{z}/{-y}/{x}?v={1-4}')).toBe(true);
  });

  it.each([
    [`${origin}/logout`],
    ['../../logout'],
    ['%2e%2e/%2e%2e/logout'],
    [`${origin.replace(/.$/, '{a-z}')}/logout`],
    [`${origin.replace(/:\/\/[^/]+$/, '://{x}')}/logout`],
    ['http://127.0.0.{1-1000}/logout'],
  ])('refuses the tile template %s', (template) => {
    expect(isAllowedTileUrlTemplate(template)).toBe(false);
  });
});
