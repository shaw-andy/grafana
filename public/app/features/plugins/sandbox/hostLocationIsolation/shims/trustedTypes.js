// createScript matches public/app/core/trustedTypesPolicy.ts: it returns the script text unchanged.
export const defaultTrustedTypesPolicy = {
  createHTML: (value) => value,
  createScript: (value) => value,
  createScriptURL: (value) => value,
};
