// Keep this file in sync with the other platform implementations!
// (Unfortunately we can't use a symlink because pnpm-publish will strip it out.)

import path from 'node:path';
import load from 'node-gyp-build';

const packageDir = import.meta.dirname;
const prebuildDir = process.env.LIBSIGNAL_TESTING
  ? path.join(packageDir, 'testing')
  : packageDir;
export default load(prebuildDir);
