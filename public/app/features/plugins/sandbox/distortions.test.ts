import { SystemJS } from '../loader/systemjs';

import { getGeneralSandboxDistortionMap } from './distortions';
import { type SandboxPluginMeta } from './types';

jest.mock('./utils', () => ({
  ...jest.requireActual('./utils'),
  logWarning: jest.fn(),
}));

// jsdom has no Worker, and the distortion map reads Worker.prototype when it is built.
Object.defineProperty(window, 'Worker', {
  configurable: true,
  value: class {
    postMessage() {}
  },
});

const meta = { id: 'sandboxed-plugin' } as SandboxPluginMeta;

function distort(value: unknown) {
  const distortion = getGeneralSandboxDistortionMap().get(value);
  if (!distortion) {
    throw new Error('expected a distortion');
  }
  return distortion(value, meta);
}

describe('sandbox distortions', () => {
  it('hides the SystemJS loader instance and prototype from sandboxed plugins', () => {
    const prototype = Object.getPrototypeOf(SystemJS);

    for (const target of [SystemJS, prototype]) {
      const replacement = distort(target);
      expect(replacement).not.toBe(target);
      expect(Reflect.get(Object(replacement), 'import')).toBeUndefined();
    }
  });

  it('replaces SystemJS loader methods with functions that throw', () => {
    const prototype = Object.getPrototypeOf(SystemJS);

    for (const method of [prototype.import, prototype.instantiate, prototype.constructor]) {
      const replacement = distort(method);
      expect(typeof replacement).toBe('function');
      expect(() => (replacement as Function)('/public/plugins/other/module.js')).toThrow(
        'The SystemJS module loader is not available in sandboxed plugins'
      );
    }
  });

  it('rejects string handlers passed to host timers', () => {
    const timeout = distort(window.setTimeout) as Function;
    const interval = distort(window.setInterval) as Function;

    expect(() => timeout.call(window, 'globalThis.escaped = true', 0)).toThrow(
      'String handlers for timers are not allowed in sandboxed plugins'
    );
    expect(() => interval.call(window, 'globalThis.escaped = true', 0)).toThrow(
      'String handlers for timers are not allowed in sandboxed plugins'
    );
  });

  it('still runs function handlers passed to host timers', async () => {
    const timeout = distort(window.setTimeout) as Function;

    const received = await new Promise((resolve) => timeout.call(window, resolve, 0, 'arg'));

    expect(received).toBe('arg');
  });
});
