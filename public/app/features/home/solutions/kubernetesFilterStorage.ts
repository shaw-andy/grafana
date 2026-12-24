import { store } from '@grafana/data';

// Kept apart from the card's query code: the profile menu imports this to clear the scope on sign-out.
export const KUBERNETES_FILTER_STORAGE_PREFIX = 'grafana.home.kubernetes.filter.';

/** Removes every saved Kubernetes card scope in this browser, including entries under the older org-only key. */
export function clearKubernetesFilters(): void {
  for (const key of Object.keys(store.all(KUBERNETES_FILTER_STORAGE_PREFIX))) {
    store.delete(KUBERNETES_FILTER_STORAGE_PREFIX + key);
  }
}
