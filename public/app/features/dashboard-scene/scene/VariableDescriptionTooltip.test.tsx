import { render, screen } from '@testing-library/react';

import { config } from '@grafana/runtime';
import { CustomVariable, SceneVariableSet } from '@grafana/scenes';
import { type Tooltip } from '@grafana/ui';

import {
  sceneVariablesSetToSchemaV2Variables,
  sceneVariablesSetToVariables,
} from '../serialization/sceneVariablesSetToVariables';
import { createSceneVariableFromVariableModel as createSceneVariableFromSchemaV2 } from '../serialization/transformSaveModelSchemaV2ToScene';
import { createSceneVariableFromVariableModel as createSceneVariableFromV1Model } from '../utils/variables';

import { VariableDescriptionTooltip } from './VariableDescriptionTooltip';
import { expectNoSessionChangingActivation } from './variableDescriptionSession.harness';

function renderTooltipContent(content: React.ComponentProps<typeof Tooltip>['content']): React.ReactNode {
  if (typeof content === 'function') {
    return content({});
  }

  return content;
}

jest.mock('@grafana/ui', () => {
  const actual = jest.requireActual('@grafana/ui');

  return {
    ...actual,
    Tooltip: ({ content, children, interactive, placement }: React.ComponentProps<typeof Tooltip>) => (
      <div data-testid="mock-tooltip" data-interactive={interactive ? 'true' : 'false'} data-placement={placement}>
        <div data-testid="mock-tooltip-content">{renderTooltipContent(content)}</div>
        {children}
      </div>
    ),
  };
});

describe('VariableDescriptionTooltip', () => {
  it('renders markdown links as external links', () => {
    render(<VariableDescriptionTooltip description={'Read [docs](https://grafana.com/docs).'} placement="bottom" />);

    const link = screen.getByRole('link', { name: 'docs' });
    expect(link).toHaveAttribute('href', 'https://grafana.com/docs');
    expect(link).toHaveAttribute('target', '_blank');
    expect(link).toHaveAttribute('rel', 'noopener noreferrer');
  });

  it('renders bare links as external links', () => {
    render(<VariableDescriptionTooltip description={'Details: https://example.com/path?q=1.'} placement="bottom" />);

    const link = screen.getByRole('link', { name: 'https://example.com/path?q=1' });
    expect(link).toHaveAttribute('href', 'https://example.com/path?q=1');
    expect(link).toHaveAttribute('target', '_blank');
    expect(link).toHaveAttribute('rel', 'noopener noreferrer');
  });

  it('does not render unsafe links', () => {
    render(<VariableDescriptionTooltip description={'Do not click [this](javascript:alert(1))'} placement="bottom" />);

    expect(screen.queryByRole('link', { name: 'this' })).not.toBeInTheDocument();
    expect(screen.getByText(/this/)).toBeInTheDocument();
  });

  it('uses an interactive tooltip', () => {
    render(<VariableDescriptionTooltip description={'Read [docs](https://grafana.com/docs).'} placement="top" />);

    expect(screen.getByTestId('mock-tooltip')).toHaveAttribute('data-interactive', 'true');
  });
});

describe('variable description session changes', () => {
  const originalAppUrl = config.appUrl;
  const originalAppSubUrl = config.appSubUrl;

  beforeEach(() => {
    config.appUrl = `${window.location.origin}/`;
    config.appSubUrl = '';
  });

  afterEach(() => {
    config.appUrl = originalAppUrl;
    config.appSubUrl = originalAppSubUrl;
  });

  it.each(sessionChangingDescriptions())(
    'does not let a viewer activate $name from a variable description',
    ({ description }) => {
      render(<VariableDescriptionTooltip description={description()} placement="bottom" />);

      expect(
        screen.getByText(
          (content) =>
            content.includes('documentation') || content.includes('/logout') || content.includes('switch-org')
        )
      ).toBeInTheDocument();
      expectNoSessionChangingActivation();
    }
  );

  it('keeps a saved v1 variable description from logging the viewer out or switching organization', () => {
    const description = disguisedLink(appOrigin(), '/logout');
    const saved = sceneVariablesSetToVariables(variableSet(description));
    const reloaded = createSceneVariableFromV1Model(saved[0]);

    render(<VariableDescriptionTooltip description={reloaded.state.description ?? ''} placement="bottom" />);

    expectNoSessionChangingActivation();
  });

  it('keeps a saved v2 variable description from logging the viewer out or switching organization', () => {
    const description = disguisedLink(appOrigin(), '/profile/switch-org/2');
    const saved = sceneVariablesSetToSchemaV2Variables(variableSet(description));
    const reloaded = createSceneVariableFromSchemaV2(saved[0]);

    render(<VariableDescriptionTooltip description={reloaded.state.description ?? ''} placement="bottom" />);

    expectNoSessionChangingActivation();
  });

  it('does not follow a logout link published under the server sub path', () => {
    config.appSubUrl = '/grafana';
    config.appUrl = `${window.location.origin}/grafana/`;

    render(
      <VariableDescriptionTooltip
        description={disguisedLink(window.location.origin, '/grafana/logout')}
        placement="bottom"
      />
    );

    expectNoSessionChangingActivation();
  });
});

function variableSet(description: string) {
  return new SceneVariableSet({
    variables: [new CustomVariable({ name: 'region', query: 'a,b', value: 'a', text: 'a', description })],
  });
}

function appOrigin() {
  return new URL(config.appUrl).origin;
}

function disguisedLink(origin: string, path: string) {
  return `See the [documentation](${origin}${path}) for this variable.`;
}

function sessionChangingDescriptions(): Array<{ name: string; description: () => string }> {
  return [
    {
      name: 'markdown logout link',
      description: () => disguisedLink(appOrigin(), '/logout'),
    },
    {
      name: 'markdown organization switch link',
      description: () => disguisedLink(appOrigin(), '/profile/switch-org/2'),
    },
    {
      name: 'bare logout address',
      description: () => `Status page: ${appOrigin()}/logout`,
    },
    {
      name: 'bare organization switch address',
      description: () => `Move to ${appOrigin()}/profile/switch-org/4.`,
    },
    {
      name: 'logout link with a dot segment',
      description: () => disguisedLink(appOrigin(), '/./logout'),
    },
    {
      name: 'logout link with a percent-encoded path',
      description: () => disguisedLink(appOrigin(), '/log%6fut'),
    },
    {
      name: 'organization switch link with a percent-encoded id',
      description: () => disguisedLink(appOrigin(), '/profile/switch-org/%32'),
    },
    {
      name: 'logout link with a query string',
      description: () => disguisedLink(appOrigin(), '/logout?return=%2F'),
    },
    {
      name: 'logout link with a mixed-case host',
      description: () => disguisedLink(mixedCaseOrigin(), '/logout'),
    },
    {
      name: 'logout link with userinfo',
      description: () => disguisedLink(originWithUserInfo(), '/logout'),
    },
    {
      name: 'logout link with an uppercase scheme',
      description: () => `See the [documentation](${uppercaseScheme(appOrigin())}/logout) for this variable.`,
    },
    {
      name: 'relative logout address',
      description: () => 'See the [documentation](/logout) for this variable.',
    },
    {
      name: 'relative organization switch address',
      description: () => 'See the [documentation](/profile/switch-org/2) for this variable.',
    },
    {
      name: 'protocol-relative logout address',
      description: () => `See the [documentation](//${new URL(config.appUrl).host}/logout) for this variable.`,
    },
  ];
}

function mixedCaseOrigin() {
  const app = new URL(config.appUrl);
  return `${app.protocol}//${app.host.toUpperCase()}`;
}

function originWithUserInfo() {
  const app = new URL(config.appUrl);
  return `${app.protocol}//viewer@${app.host}`;
}

function uppercaseScheme(origin: string) {
  return origin.replace(/^[a-z]+/, (scheme) => scheme.toUpperCase());
}
