import { textUtil } from '@grafana/data';
import { config } from '@grafana/runtime';
import { useUrlParams } from 'app/core/navigation/hooks';

import { isValidRepoType } from '../guards';

const K8S_NAME_RE = /^[a-z0-9][a-z0-9-]{0,252}$/;

function normalizeHostname(hostname: string): string {
  return hostname.toLowerCase().replace(/\.+$/, '');
}

function parseUrl(value: string): URL | undefined {
  try {
    return new URL(value);
  } catch {
    return undefined;
  }
}

function grafanaHostnames(): Set<string> {
  const hostnames = new Set([normalizeHostname(window.location.hostname)]);
  const appHostname = config.appUrl ? parseUrl(config.appUrl)?.hostname : undefined;
  if (appHostname) {
    hostnames.add(normalizeHostname(appHostname));
  }
  return hostnames;
}

/**
 * These params are opened as links from banners, so anyone who can send a signed-in user a URL controls them.
 * Only absolute http(s) URLs on another host are accepted: relative and same-host URLs would be requested with
 * the user's Grafana session cookie (e.g. /logout), and cookies are shared across ports and schemes of a host.
 */
function toExternalRepositoryUrl(value: string | null): string | undefined {
  if (!value) {
    return undefined;
  }

  let decoded: string;
  try {
    decoded = decodeURIComponent(value);
  } catch {
    return undefined;
  }

  const url = parseUrl(decoded);
  if (!url || (url.protocol !== 'http:' && url.protocol !== 'https:')) {
    return undefined;
  }

  if (grafanaHostnames().has(normalizeHostname(url.hostname))) {
    return undefined;
  }

  return textUtil.sanitizeUrl(url.href);
}

export const usePullRequestParam = () => {
  const [params] = useUrlParams();
  const prParam = params.get('pull_request_url');
  const newPrParam = params.get('new_pull_request_url');
  const repoUrl = params.get('repo_url');
  const repoType = params.get('repo_type');
  const resourcePushedTo = params.get('resource_pushed_to');
  const actionParam = params.get('action');
  const prTitleParam = params.get('pr_title');
  const decodedRepoType = repoType ? decodeURIComponent(repoType) : undefined;
  const decodedResourcePushedTo = resourcePushedTo ? decodeURIComponent(resourcePushedTo) : undefined;

  return {
    prURL: toExternalRepositoryUrl(prParam),
    newPrURL: toExternalRepositoryUrl(newPrParam),
    repoURL: toExternalRepositoryUrl(repoUrl),
    repoType: isValidRepoType(decodedRepoType) ? decodedRepoType : undefined,
    resourcePushedTo:
      decodedResourcePushedTo && K8S_NAME_RE.test(decodedResourcePushedTo) ? decodedResourcePushedTo : undefined,
    action: actionParam === 'create' || actionParam === 'delete' || actionParam === 'update' ? actionParam : undefined,
    // useUrlParams reads via URLSearchParams.get, which already percent-decodes; re-sanitize the
    // single-line shape defensively in case the param was hand-crafted in the URL.
    prTitle: prTitleParam ? prTitleParam.replace(/\s+/g, ' ').trim().slice(0, 255) : undefined,
  };
};
