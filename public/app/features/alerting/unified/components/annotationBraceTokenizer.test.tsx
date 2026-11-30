import { cleanup, render } from 'test/test-utils';

import { setPluginLinksHook, setReturnToPreviousHook } from '@grafana/runtime';
import { AlertState, type AlertmanagerAlert } from 'app/plugins/datasource/alertmanager/types';
import { type Alert } from 'app/types/unified-alerting';

import { setupMswServer } from '../mockApi';
import { mockAlertmanagerAlert, mockCombinedRule, mockPromAlert, mockPromAlertingRule } from '../mocks';
import { AlertmanagerProvider } from '../state/AlertmanagerContext';
import { setupDataSources } from '../testSetup/datasources';
import { Annotation } from '../utils/constants';
import { GRAFANA_RULES_SOURCE_NAME } from '../utils/datasource';

import { AnnotationDetailsField } from './AnnotationDetailsField';
import { Tokenize } from './Tokenize';
import { AlertDetails } from './alert-groups/AlertDetails';
import { AnnotationValue, Details } from './rule-viewer/Details';
import { AlertInstanceDetails } from './rules/AlertInstanceDetails';
import { RuleDetails } from './rules/RuleDetails';
import { RuleDetailsAnnotations } from './rules/RuleDetailsAnnotations';
import { RulesTable } from './rules/RulesTable';

setupMswServer();
setPluginLinksHook(() => ({ links: [], isLoading: false }));
setReturnToPreviousHook(() => () => undefined);

// Four times as many characters. A linear scan of one line stays near 4x.
// Tokenize builds /(?<before>.*?)({{(?<token>.*?)}}|$)/g, which retries a failed
// closing-brace match at every position, so the same step is about 16x.
const SMALL_LINE = 16_000;
const LARGE_LINE = 64_000;
const SCALE = LARGE_LINE / SMALL_LINE;
const QUADRATIC_RATIO = SCALE * SCALE;

function braceLine(length: number): string {
  return '{'.repeat(length);
}

function elapsed(paint: () => void): number {
  const samples: number[] = [];
  for (let i = 0; i < 2; i++) {
    cleanup();
    const start = performance.now();
    paint();
    samples.push(performance.now() - start);
  }
  return Math.min(...samples);
}

// Subtract a short render so component setup does not hide the scan, then
// require the longer line to stay well below the quadratic ratio.
function expectLinearBraceScan(paint: (value: string) => HTMLElement) {
  const baseline = elapsed(() => {
    paint(braceLine(256));
  });
  const small = elapsed(() => {
    paint(braceLine(SMALL_LINE));
  });
  const large = elapsed(() => {
    paint(braceLine(LARGE_LINE));
  });
  const smallWork = Math.max(small - baseline, 1);
  const largeWork = Math.max(large - baseline, 1);
  const ratio = largeWork / smallWork;

  expect(ratio).toBeLessThan(QUADRATIC_RATIO / 2);

  cleanup();
  const value = braceLine(LARGE_LINE);
  const view = paint(value);
  const text = view.textContent ?? '';
  expect(text.includes('{'.repeat(1_000))).toBe(true);
  expect(text.length).toBeGreaterThanOrEqual(value.length);
}

describe('annotation brace tokenizer', () => {
  jest.setTimeout(60_000);

  beforeAll(() => {
    setupDataSources();
  });

  it('renders a template token in ordinary annotation text', () => {
    const view = render(<Tokenize input={'cpu on {{ $labels.instance }} is high'} />);

    expect(view.container).toHaveTextContent('cpu on');
    expect(view.container).toHaveTextContent('{{ $labels.instance }}');
    expect(view.container).toHaveTextContent('is high');
  });

  it('tokenizes a long unmatched brace line in linear time', () => {
    expectLinearBraceScan((value) => render(<Tokenize input={value} />).container);
  });

  it('tokenizes a long summary in the annotation field in linear time', () => {
    expectLinearBraceScan(
      (value) => render(<AnnotationDetailsField annotationKey={Annotation.summary} value={value} />).container
    );
  });

  it('tokenizes a long annotation on the rule page in linear time', () => {
    expectLinearBraceScan((value) => {
      const rule = mockCombinedRule({
        promRule: mockPromAlertingRule({
          annotations: { summary: value },
        }),
      });
      return render(<Details rule={rule} />).container;
    });
  });

  it('tokenizes a long annotation in the rule viewer value in linear time', () => {
    expectLinearBraceScan((value) => render(<AnnotationValue value={value} />).container);
  });

  it('tokenizes a long annotation when the alert list row is expanded in linear time', () => {
    // Rule action buttons resolve permissions after paint. That update is outside the tokenizer.
    jest.spyOn(console, 'error').mockImplementation(() => {});
    expectLinearBraceScan((value) => {
      const rule = mockCombinedRule({
        annotations: { summary: value, description: 'steady' },
      });
      return render(<RuleDetails rule={rule} />).container;
    });
  });

  it('tokenizes each saved annotation in the expanded rule details in linear time', () => {
    expectLinearBraceScan((value) => render(<RuleDetailsAnnotations annotations={[['summary', value]]} />).container);
  });

  it('tokenizes a long instance annotation in linear time', () => {
    expectLinearBraceScan((value) => {
      const instance: Alert = mockPromAlert({
        annotations: { summary: value },
      });
      return render(<AlertInstanceDetails instance={instance} />).container;
    });
  });

  it('tokenizes a long alert-group annotation in linear time', () => {
    expectLinearBraceScan((value) => {
      const alert: AlertmanagerAlert = mockAlertmanagerAlert({
        annotations: { summary: value },
        status: { inhibitedBy: [], silencedBy: [], state: AlertState.Active },
      });
      return render(
        <AlertmanagerProvider accessType="notification" alertmanagerSourceName={GRAFANA_RULES_SOURCE_NAME}>
          <AlertDetails alert={alert} alertManagerSourceName={GRAFANA_RULES_SOURCE_NAME} />
        </AlertmanagerProvider>
      ).container;
    });
  });

  it('tokenizes the alert-list summary column in linear time', () => {
    // The rule menu resolves permissions after paint. That update is outside the summary tokenizer.
    jest.spyOn(console, 'error').mockImplementation(() => {});
    expectLinearBraceScan((value) => {
      const rule = mockCombinedRule({
        annotations: { [Annotation.summary]: value },
      });
      return render(<RulesTable rules={[rule]} showSummaryColumn />).container;
    });
  });
});
