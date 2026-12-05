import { createColors } from './createColors';
import { createVisualizationColors } from './createVisualizationColors';

describe('createVizColors', () => {
  const darkThemeColors = createColors({});
  const vizColors = createVisualizationColors(darkThemeColors);

  it('Can map named colors to real color', () => {
    expect(vizColors.getColorByName('green')).toBe('#73BF69');
  });

  it('Can map named colors using old aliases to real color', () => {
    expect(vizColors.getColorByName('dark-green')).toBe('#37872D');
  });

  it('Can get color from palette', () => {
    expect(vizColors.palette[0]).not.toBeUndefined();
  });

  it('returns color if specified as hex or rgb/a', () => {
    expect(vizColors.getColorByName('#ff0000')).toBe('#ff0000');
    expect(vizColors.getColorByName('#ff0000')).toBe('#ff0000');
    expect(vizColors.getColorByName('#FF0000')).toBe('#FF0000');
    expect(vizColors.getColorByName('#CCC')).toBe('#CCC');
    expect(vizColors.getColorByName('rgb(0,0,0)')).toBe('rgb(0,0,0)');
    expect(vizColors.getColorByName('rgba(0,0,0,1)')).toBe('rgba(0,0,0,1)');
  });

  it('returns hex for named color that is not a part of named colors palette', () => {
    expect(vizColors.getColorByName('lime')).toBe('#00ff00');
  });

  // A color that is not a single parsed color must not be returned unchanged.
  // These strings are valid CSS background values, so a panel that copies the
  // result into the background shorthand makes the browser request the address.
  it.each([
    'url(/logout)',
    'url("/logout")',
    "url('/logout')",
    'url(/logout), rgb(0,0,0)',
    'url("/logout"), rgb(0,0,0)',
    'image-set(url("/logout") 1x)',
    'linear-gradient(red, url(/logout))',
    'red), url("/logout"), hsl(from red',
    'hsl(0 0% 0%) url(/logout)',
  ])('rejects a CSS image value %s', (value) => {
    expect(vizColors.getColorByName(value)).toBe('#808080');
  });
});
