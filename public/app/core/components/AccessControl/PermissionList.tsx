import { useMemo } from 'react';

import { Trans } from '@grafana/i18n';

import { PermissionListItem } from './PermissionListItem';
import { type ResourcePermission } from './types';

interface Props {
  title: string;
  compareKey: 'builtInRole' | 'userLogin' | 'team';
  items: ResourcePermission[];
  permissionLevels: string[];
  canSet: boolean;
  onRemove: (item: ResourcePermission) => void;
  onChange: (resourcePermission: ResourcePermission, permission: string) => void;
}

export const PermissionList = ({ title, items, compareKey, permissionLevels, canSet, onRemove, onChange }: Props) => {
  const computed = useMemo(() => {
    // Keys are user-controlled (logins, team names), so a Map is used to avoid collisions with
    // Object.prototype properties such as __proto__ or constructor.
    const keep = new Map<string, ResourcePermission>();
    for (let item of items) {
      const key = item[compareKey]!;
      const kept = keep.get(key);
      if (!kept) {
        keep.set(key, item);
        continue;
      }

      if (item.actions.length > kept.actions.length) {
        keep.set(key, item);
        continue;
      }

      // Determine which permission to keep for display
      // If the same permission has been applied more than once (i.e. one copy is ready kept)
      if (item.actions.length === kept.actions.length) {
        // replace the kept permission if it is managed and this item is not (i.e. it is inherited or provisioned)
        if (kept.isManaged && !item.isManaged) {
          keep.set(key, item);
        }
      }
    }
    return Array.from(keep.values());
  }, [items, compareKey]);

  if (computed.length === 0) {
    return null;
  }

  return (
    <div>
      <table className="filter-table gf-form-group">
        <thead>
          <tr>
            <th style={{ width: '1%' }} />
            <th>{title}</th>
            <th style={{ width: '1%' }} />

            <th style={{ width: '40%' }}>
              <Trans i18nKey="access-control.permission-list.permission">Permission</Trans>
            </th>

            <th style={{ width: '1%' }} />
            <th style={{ width: '1%' }} />
          </tr>
        </thead>
        <tbody>
          {computed.map((item, index) => (
            <PermissionListItem
              item={item}
              onRemove={onRemove}
              onChange={onChange}
              canSet={canSet}
              key={`${index}-${item.userId}`}
              permissionLevels={permissionLevels}
            />
          ))}
        </tbody>
      </table>
    </div>
  );
};
