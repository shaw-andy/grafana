import { render, screen } from '@testing-library/react';
import { type FormEvent } from 'react';
import { TestProvider } from 'test/helpers/TestProvider';

import { SceneTimeRange } from '@grafana/scenes';
import { type Dashboard } from '@grafana/schema';
import { type Spec as DashboardV2Spec } from '@grafana/schema/apis/dashboard.grafana.app/v2';

import { detectDashboardChanges } from '../../saving/DetectChangesWorker';
import { getRawDashboardChanges, getRawDashboardV2Changes } from '../../saving/getDashboardChanges';
import { DashboardScene } from '../../scene/DashboardScene';
import { activateFullSceneTree } from '../../utils/test-utils';
import { JsonModelEditView } from '../JsonModelEditView';
import { VersionsEditView } from '../VersionsEditView';

import { VersionHistoryComparison } from './VersionHistoryComparison';
import { type Diff, type Diffs, jsonDiff } from './utils';

jest.mock('app/core/components/MonacoDiffEditor/MonacoDiffEditor', () => ({
  MonacoDiffEditor: () => <div data-testid="json-diff-editor" />,
}));

const mockListDashboardHistory = jest.fn();

jest.mock('app/features/dashboard/api/dashboard_api', () => ({
  getDashboardAPI: () =>
    Promise.resolve({
      listDashboardHistory: mockListDashboardHistory,
    }),
}));

// Names that already exist on Object.prototype. Grouping a diff under one of these
// uses the inherited value instead of a list the comparison can render.
const inheritedFieldNames = [
  'toString',
  'constructor',
  '__proto__',
  'valueOf',
  'hasOwnProperty',
  'isPrototypeOf',
  'propertyIsEnumerable',
  'toLocaleString',
  '__defineGetter__',
  '__defineSetter__',
  '__lookupGetter__',
  '__lookupSetter__',
];

const marker = 'inherited-field-marker';
const replacement = 'inherited-field-replacement';

function classicDocument(overrides: Record<string, unknown> = {}) {
  return {
    title: 'Before',
    uid: 'dash-1',
    schemaVersion: 41,
    editable: true,
    panels: [],
    tags: [],
    time: { from: 'now-6h', to: 'now' },
    refresh: '5s',
    ...overrides,
  };
}

function v2Document(overrides: Record<string, unknown> = {}) {
  return {
    title: 'Before',
    elements: {},
    variables: [],
    layout: { kind: 'GridLayout', spec: { items: [] } },
    timeSettings: { from: 'now-6h', to: 'now', autoRefresh: '5s' },
    ...overrides,
  };
}

// Build the JSON text an editor would save, then parse it the way the API client does.
// Assignment would invoke the __proto__ setter, so the field is inserted in the document text.
function documentWithField(base: Record<string, unknown>, name: string, value: unknown): string {
  const json = JSON.stringify(base);
  const field = `${JSON.stringify(name)}:${JSON.stringify(value)}`;
  if (json === '{}') {
    return `{${field}}`;
  }
  return `${json.slice(0, -1)},${field}}`;
}

function parseDocument(base: Record<string, unknown>, name?: string, value?: unknown): Record<string, unknown> {
  const text = name === undefined ? JSON.stringify(base) : documentWithField(base, name, value);
  return JSON.parse(text);
}

function ownGroup(diffs: Diffs, key: string): Diff[] | undefined {
  if (!Object.prototype.hasOwnProperty.call(diffs, key)) {
    return undefined;
  }
  const group = diffs[key];
  if (!Array.isArray(group)) {
    return undefined;
  }
  return group;
}

function expectTitleChange(diffs: Diffs) {
  const title = ownGroup(diffs, 'title');
  expect(title).toEqual([
    expect.objectContaining({
      op: 'replace',
      path: ['title'],
      originalValue: 'Before',
      value: 'After',
    }),
  ]);
}

function expectFieldChange(diffs: Diffs, name: string, op: Diff['op'], value: unknown, originalValue: unknown) {
  const group = ownGroup(diffs, name);
  expect(group).toEqual([
    expect.objectContaining({
      op,
      path: [name],
      value,
      originalValue,
    }),
  ]);
}

describe('dashboard diff grouping of inherited property names', () => {
  describe('jsonDiff', () => {
    it.each(inheritedFieldNames)('keeps an added top-level %s field together with the other changes', (fieldName) => {
      const lhs = parseDocument(classicDocument());
      const rhs = parseDocument(classicDocument({ title: 'After' }), fieldName, marker);

      const diffs = jsonDiff(lhs, rhs);

      expectTitleChange(diffs);
      expectFieldChange(diffs, fieldName, 'add', marker, undefined);
    });

    it.each(inheritedFieldNames)('keeps a removed top-level %s field in the diff', (fieldName) => {
      const lhs = parseDocument(classicDocument(), fieldName, marker);
      const rhs = parseDocument(classicDocument({ title: 'After' }));

      const diffs = jsonDiff(lhs, rhs);

      expectTitleChange(diffs);
      expectFieldChange(diffs, fieldName, 'remove', undefined, marker);
    });

    it.each(inheritedFieldNames)('keeps a replaced top-level %s field in the diff', (fieldName) => {
      const lhs = parseDocument(classicDocument(), fieldName, marker);
      const rhs = parseDocument(classicDocument({ title: 'After' }), fieldName, replacement);

      const diffs = jsonDiff(lhs, rhs);

      expectTitleChange(diffs);
      expectFieldChange(diffs, fieldName, 'replace', replacement, marker);
    });

    it('still groups a nested toString field under its parent path', () => {
      const lhs = parseDocument(classicDocument({ panels: [{ id: 1, title: 'Panel' }] }));
      const rhs = parseDocument(
        classicDocument({
          panels: [{ id: 1, title: 'Panel', toString: marker }],
        })
      );

      const diffs = jsonDiff(lhs, rhs);
      const panels = ownGroup(diffs, 'panels');

      expect(panels).toEqual([
        expect.objectContaining({
          op: 'add',
          path: ['panels', '0', 'toString'],
          value: marker,
        }),
      ]);
    });
  });

  describe('callers that compare saved dashboard models', () => {
    it.each(inheritedFieldNames)(
      'getRawDashboardChanges reports the title change when the saved spec adds %s',
      (fieldName) => {
        const initial = parseDocument(classicDocument()) as unknown as Dashboard;
        const changed = parseDocument(classicDocument({ title: 'After' }), fieldName, marker) as unknown as Dashboard;

        const result = getRawDashboardChanges(initial, changed, false, false, false);

        expect(result.hasChanges).toBe(true);
        expect(result.diffCount).toBeGreaterThanOrEqual(2);
        expectTitleChange(result.diffs);
        expectFieldChange(result.diffs, fieldName, 'add', marker, undefined);
      }
    );

    it.each(inheritedFieldNames)(
      'getRawDashboardV2Changes reports the title change when the spec adds %s',
      (fieldName) => {
        const initial = parseDocument(v2Document()) as unknown as DashboardV2Spec;
        const changed = parseDocument(v2Document({ title: 'After' }), fieldName, marker) as unknown as DashboardV2Spec;

        const result = getRawDashboardV2Changes(initial, changed, false, false, false);

        expect(result.hasChanges).toBe(true);
        expect(result.diffCount).toBeGreaterThanOrEqual(2);
        expectTitleChange(result.diffs);
        expectFieldChange(result.diffs, fieldName, 'add', marker, undefined);
      }
    );

    it.each(inheritedFieldNames)(
      'detectDashboardChanges reports the saved change when a model adds %s',
      (fieldName) => {
        const initial = parseDocument(classicDocument()) as unknown as Dashboard;
        const changed = parseDocument(classicDocument({ title: 'After' }), fieldName, marker) as unknown as Dashboard;

        // DetectChangesWorker passes the stored model first and the edited model second.
        const result = detectDashboardChanges(initial, changed);

        expect(result.hasChanges).toBe(true);
        expect(result.diffCount).toBeGreaterThanOrEqual(2);
        expect(ownGroup(result.diffs, 'title')?.length).toBeGreaterThan(0);
        expect(ownGroup(result.diffs, fieldName)?.length).toBeGreaterThan(0);
      }
    );
  });

  describe('version history comparison', () => {
    it.each(['toString', 'constructor', '__proto__'])(
      'renders the other changes when a saved version adds %s',
      async (fieldName) => {
        const editor = new JsonModelEditView({});
        jest.spyOn(editor, 'getSaveModel').mockReturnValue({ title: 'Before' } as Dashboard);

        const previous = parseDocument(classicDocument());
        const editedText = documentWithField(classicDocument({ title: 'After' }), fieldName, marker);
        editor.setState({ jsonText: editedText });
        const edited = editor.getEditedSaveModel() as Record<string, unknown>;
        // History stores the spec and the client parses it again on the way back.
        const savedSpec = JSON.parse(JSON.stringify(edited)) as Record<string, unknown>;

        expect(Object.prototype.hasOwnProperty.call(savedSpec, fieldName)).toBe(true);
        expect(savedSpec[fieldName]).toBe(marker);

        mockListDashboardHistory.mockResolvedValue({
          metadata: { continue: '' },
          items: [
            {
              apiVersion: 'dashboard.grafana.app/v1',
              kind: 'Dashboard',
              metadata: {
                name: 'dash-1',
                generation: 2,
                creationTimestamp: '2017-02-23T17:43:01-08:00',
                annotations: {
                  'grafana.app/updatedBy': 'editor',
                  'grafana.app/message': 'added field',
                },
              },
              spec: savedSpec,
            },
            {
              apiVersion: 'dashboard.grafana.app/v1',
              kind: 'Dashboard',
              metadata: {
                name: 'dash-1',
                generation: 1,
                creationTimestamp: '2017-02-22T17:43:01-08:00',
                annotations: {
                  'grafana.app/updatedBy': 'editor',
                  'grafana.app/message': '',
                },
              },
              spec: previous,
            },
          ],
        });

        const versionsView = new VersionsEditView({});
        const dashboard = new DashboardScene({
          $timeRange: new SceneTimeRange({}),
          title: 'Before',
          uid: 'dash-1',
          version: 2,
          meta: { canEdit: true },
          editview: versionsView,
        });

        activateFullSceneTree(dashboard);
        await new Promise((resolve) => setTimeout(resolve, 1));
        dashboard.onEnterEditMode();
        versionsView.activate();
        await new Promise((resolve) => setTimeout(resolve, 1));

        const check = {
          preventDefault: jest.fn(),
          currentTarget: { checked: true },
        } as unknown as FormEvent<HTMLInputElement>;
        versionsView.onCheck(check, 2);
        versionsView.onCheck(check, 1);
        versionsView.getDiff();

        expect(versionsView.diffData.lhs).toBe(previous);
        expect(versionsView.diffData.rhs).toBe(savedSpec);

        render(
          <TestProvider>
            <VersionHistoryComparison
              baseInfo={versionsView.state.baseInfo!}
              newInfo={versionsView.state.newInfo!}
              diffData={versionsView.diffData}
              isNewLatest={versionsView.state.isNewLatest!}
              onRestore={jest.fn().mockResolvedValue(true)}
            />
          </TestProvider>
        );

        expect(screen.getByText('After')).toBeInTheDocument();
        expect(screen.getByText(marker)).toBeInTheDocument();
        expect(screen.getByText(fieldName)).toBeInTheDocument();
      }
    );
  });
});
