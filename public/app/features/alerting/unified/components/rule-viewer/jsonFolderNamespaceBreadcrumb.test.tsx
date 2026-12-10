import { render, screen } from 'test/test-utils';

import { Breadcrumbs } from 'app/core/components/Breadcrumbs/Breadcrumbs';
import { buildBreadcrumbs } from 'app/core/components/Breadcrumbs/utils';
import { type CombinedRuleNamespace } from 'app/types/unified-alerting';

import { GRAFANA_RULES_SOURCE_NAME } from '../../utils/datasource';
import { decodeGrafanaNamespace } from '../expressions/util';

import { buildRuleViewerParentItem } from './pageNav';

const RULE_NAME = 'High CPU';
const GROUP_NAME = 'cpu';
const SECTION_NAV = { text: 'Alert rules' };

/**
 * Same chain the rule viewer uses: decode the ruler namespace, build the page-nav
 * parent item, then render the chrome breadcrumbs for that nav item.
 */
function renderRuleViewerBreadcrumbs(namespaceName: string) {
  const namespace: CombinedRuleNamespace = {
    name: namespaceName,
    rulesSource: GRAFANA_RULES_SOURCE_NAME,
    groups: [],
  };
  const decoded = decodeGrafanaNamespace(namespace);
  const pageNav = {
    text: RULE_NAME,
    parentItem: buildRuleViewerParentItem(GROUP_NAME, {
      displayName: decoded.name,
      parentNames: decoded.parents,
      identifier: { uid: 'folder-uid' },
      dataSourceUID: GRAFANA_RULES_SOURCE_NAME,
    }),
  };

  render(<Breadcrumbs breadcrumbs={buildBreadcrumbs(SECTION_NAV, pageNav)} />);
}

describe('rule viewer breadcrumbs for JSON folder titles', () => {
  it('shows a string-array folder path as folder names', () => {
    renderRuleViewerBreadcrumbs('["Parent","Child"]');

    expect(screen.getByRole('link', { name: 'Parent' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Child' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: GROUP_NAME })).toBeInTheDocument();
    expect(screen.getByText(RULE_NAME)).toBeInTheDocument();
  });

  it.each(['[{}]', '[{ }]', '[{"not":"text"},"Alerts"]', '["parent",{"a":1}]', '[1]', '[true]', '[["nested"]]'])(
    'shows the original folder title when a JSON element is not a string: %s',
    (title) => {
      renderRuleViewerBreadcrumbs(title);

      expect(screen.getByRole('link', { name: title })).toBeInTheDocument();
      expect(screen.getByRole('link', { name: GROUP_NAME })).toBeInTheDocument();
      expect(screen.getByText(RULE_NAME)).toBeInTheDocument();
      expect(screen.queryByText('[object Object]')).not.toBeInTheDocument();
    }
  );
});
