import fs from 'fs';
import os from 'os';
import path from 'path';

import { formatFiles, getFilesToFormat } from './commands';
import { variantFor } from './variants';

describe('formatFiles', () => {
  let base: string;

  beforeEach(() => {
    base = fs.mkdtempSync(path.join(os.tmpdir(), 'api-client-gen-'));
    jest.spyOn(console, 'log').mockImplementation(() => {});
    jest.spyOn(console, 'warn').mockImplementation(() => {});
  });

  afterEach(() => {
    jest.restoreAllMocks();
    fs.rmSync(base, { recursive: true, force: true });
  });

  it.each(['dashboard"; touch marker; echo "', '$(touch marker)', '`touch marker`'])(
    'does not interpret shell syntax in file paths (%s)',
    (groupName) => {
      formatFiles(base, getFilesToFormat(variantFor(false), groupName, 'v1'));

      expect(fs.existsSync(path.join(base, 'marker'))).toBe(false);
    }
  );
});
