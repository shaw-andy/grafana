import Enquirer from 'enquirer';

import { getOpenAPISpecs } from './openapi.ts';
import { variantFor } from './variants.ts';

export interface GeneratorAnswers {
  isEnterprise: boolean;
  apiInfo: string;
  groupName: string;
  group: string;
  version: string;
  reducerPath: string;
  endpoints: string;
}

// Answers end up in file paths, generated TypeScript and command arguments, so only lowercase
// DNS-style segments are accepted (e.g. dashboard, notifications.alerting, grafana-testdata-datasource).
const GROUP_NAME_PATTERN = '[a-z0-9]+(?:-[a-z0-9]+)*(?:\\.[a-z0-9]+(?:-[a-z0-9]+)*)*';
const GROUP_NAME_REGEX = new RegExp(`^${GROUP_NAME_PATTERN}$`);
const GROUP_REGEX = new RegExp(`^${GROUP_NAME_PATTERN}\\.grafana\\.app$`);
const IDENTIFIER_REGEX = /^[A-Za-z_$][\w$]*$/;
const ENDPOINT_REGEX = /^['"]?[A-Za-z_$][\w$]*['"]?$/;

export function validateGroupName(groupName: string): true | string {
  return GROUP_NAME_REGEX.test(groupName ?? '')
    ? true
    : 'Group name may only contain lowercase letters, numbers, hyphens and dots (e.g. dashboard, notifications.alerting)';
}

export function validateGroup(group: string): true | string {
  return GROUP_REGEX.test(group ?? '') ? true : 'Group should be in format: name.grafana.app';
}

export function validateVersion(version: string): true | string {
  return version && /^v\d+([a-z]+\d+)?$/.test(version)
    ? true
    : 'Version should be in format: v1, v2, v0alpha1, v1beta2, etc.';
}

function formatConfirmValue(value: boolean | string): string {
  return value === true || value === 'true' ? 'yes' : 'no';
}

export async function confirmUpdateExistingClient(groupName: string, version: string): Promise<boolean> {
  const { shouldUpdate } = await Enquirer.prompt<{ shouldUpdate: boolean }>({
    type: 'confirm',
    name: 'shouldUpdate',
    message: `API client ${groupName}/${version} already exists. Regenerate endpoints from the existing config instead?`,
    initial: true,
    format: formatConfirmValue,
  });

  return shouldUpdate;
}

export function validateReducerPath(input: string): true | string {
  return IDENTIFIER_REGEX.test(input ?? '') && (input.endsWith('API') || /API[a-z]\d+[a-z]*\d*$/.test(input))
    ? true
    : 'Reducer path should be an identifier ending with "API" or "API<version>" (e.g. dashboardAPI, dashboardAPIv0alpha1)';
}

export function validateEndpoints(input: string): true | string {
  const endpoints = (input ?? '')
    .split(',')
    .map((endpoint) => endpoint.trim())
    .filter(Boolean);
  return endpoints.every((endpoint) => ENDPOINT_REGEX.test(endpoint))
    ? true
    : 'Endpoints should be a comma-separated list of operation names (e.g. getDashboard, listDashboard)';
}

/** Re-check every answer before anything is written, regardless of how the answers were collected. */
export function assertValidAnswers(answers: Omit<GeneratorAnswers, 'isEnterprise' | 'apiInfo'>) {
  const errors = [
    validateGroupName(answers.groupName),
    validateGroup(answers.group),
    validateVersion(answers.version),
    validateReducerPath(answers.reducerPath),
    validateEndpoints(answers.endpoints),
  ].filter((result): result is string => result !== true);

  if (errors.length > 0) {
    throw new Error(`Invalid API client generator answers:\n${errors.map((error) => `- ${error}`).join('\n')}`);
  }
}

/** Derive a default group name from a snapshot filename, dropping characters a group name cannot contain. */
export function parseGroupName(apiInfo: string): string {
  const raw = apiInfo.split('.grafana.app-')[0] ?? '';
  const sanitized = raw
    .toLowerCase()
    .replace(/[^a-z0-9.-]/g, '')
    .replace(/([.-])[.-]+/g, '$1')
    .replace(/^[.-]+|[.-]+$/g, '');
  return validateGroupName(sanitized) === true ? sanitized : '';
}

export function parseVersion(apiInfo: string): string {
  const version = apiInfo.split('.grafana.app-')[1]?.replace(/\.json$/, '') ?? '';
  return validateVersion(version) === true ? version : '';
}

export function deriveReducerPath(groupName: string, version: string): string {
  const camel = groupName.replace(/[.-]([a-z0-9])/g, (_, char: string) => char.toUpperCase());
  return `${camel}API${version}`;
}

export async function runPrompts(basePath: string): Promise<GeneratorAnswers> {
  // 1. Enterprise?
  const { isEnterprise } = await Enquirer.prompt<{ isEnterprise: boolean }>({
    type: 'confirm',
    name: 'isEnterprise',
    message: 'Is this a Grafana Enterprise API?',
    initial: false,
    format: formatConfirmValue,
  });

  // 2. Pick OpenAPI spec
  const specs = getOpenAPISpecs(basePath, variantFor(isEnterprise));
  const autocompleteOptions = {
    type: 'autocomplete' as const,
    name: 'apiInfo',
    message: 'OpenAPI spec:',
    limit: 50,
    choices: specs,
    validate: (input: string) => (input?.trim() ? true : 'Selection is required'),
  };
  const { apiInfo } = await Enquirer.prompt<{ apiInfo: string }>(autocompleteOptions);

  // Compute defaults from the spec filename
  const defaultGroupName = parseGroupName(apiInfo);
  const defaultVersion = parseVersion(apiInfo);
  const defaultGroup = `${defaultGroupName}.grafana.app`;
  const defaultReducerPath = deriveReducerPath(defaultGroupName, defaultVersion);

  // 3-7. Remaining prompts
  const rest = await Enquirer.prompt<Omit<GeneratorAnswers, 'isEnterprise' | 'apiInfo'>>([
    {
      type: 'input',
      name: 'groupName',
      message: 'API group name:',
      initial: defaultGroupName,
      validate: validateGroupName,
    },
    {
      type: 'input',
      name: 'group',
      message: 'API group:',
      initial: defaultGroup,
      validate: validateGroup,
    },
    {
      type: 'input',
      name: 'version',
      message: 'API version:',
      initial: defaultVersion,
      validate: validateVersion,
    },
    {
      type: 'input',
      name: 'reducerPath',
      message: 'Reducer path:',
      initial: defaultReducerPath,
      validate: validateReducerPath,
    },
    {
      type: 'input',
      name: 'endpoints',
      message: 'Endpoints to include (comma-separated, optional):',
      validate: validateEndpoints,
    },
  ]);

  assertValidAnswers(rest);
  return { isEnterprise, apiInfo, ...rest };
}
