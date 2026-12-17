import { useMemo } from 'react';

import {
  type IconName,
  type LinkModel,
  type LogRowModel,
  PluginExtensionPoints,
  type PluginExtensionResourceAttributesContext,
  type TimeRange,
} from '@grafana/data';
import { usePluginLinks } from '@grafana/runtime';

interface LinkModelWithIcon extends LinkModel {
  icon?: IconName;
}

export const useAttributesExtensionLinks = (row: LogRowModel, timeRange: TimeRange) => {
  const context: PluginExtensionResourceAttributesContext = useMemo(() => {
    return {
      attributes: Object.fromEntries(Object.entries(row.labels).map(([key, value]) => [key, [value]])),
      timeRange: { from: timeRange.from.valueOf(), to: timeRange.to.valueOf() },
      datasource: {
        type: row.datasourceType ?? '',
        uid: row.datasourceUid ?? '',
      },
    };
  }, [row.labels, row.datasourceType, row.datasourceUid, timeRange]);

  const { links } = usePluginLinks({
    extensionPointId: PluginExtensionPoints.LogsViewResourceAttributes,
    limitPerPlugin: 10,
    context,
  });

  return useMemo(() => {
    // Keys are label names from log data, so the map must not inherit properties such as `constructor` or `__proto__`.
    const linksByCategory: Record<string, LinkModelWithIcon[]> = Object.create(null);
    for (const link of links) {
      if (link.category) {
        const linkModel: LinkModelWithIcon = {
          href: link.path ?? '',
          target: '_blank',
          origin: undefined,
          title: link.title,
          onClick: link.onClick,
          icon: link.icon,
        };

        const existing = getAttributeExtensionLinks(linksByCategory, link.category);
        if (existing) {
          existing.push(linkModel);
        } else {
          linksByCategory[link.category] = [linkModel];
        }
      }
    }
    return linksByCategory;
  }, [links]);
};

export const getAttributeExtensionLinks = (
  linksByCategory: Record<string, LinkModelWithIcon[]> | undefined,
  label: string
): LinkModelWithIcon[] | undefined => {
  if (!linksByCategory || !Object.prototype.hasOwnProperty.call(linksByCategory, label)) {
    return undefined;
  }
  const links = linksByCategory[label];
  return Array.isArray(links) ? links : undefined;
};
