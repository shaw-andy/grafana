import { type Monaco, type monacoTypes } from '@grafana/ui';

type MonacoObject = monacoTypes.editor.ITextModel | monacoTypes.editor.IEditor;

const knownMonacoObjects = new WeakSet<object>();
const pluginOwnedObjects = new Map<string, WeakSet<object>>();
const pluginOwnedLanguages = new Map<string, Set<string>>();
const trackedMonacoInstances = new WeakSet<object>();
let currentMonaco: Monaco | undefined;

// An inert placeholder handed to plugins instead of editor objects they do not own.
const BLOCKED_MONACO_OBJECT = Object.freeze(Object.create(null));

function getOwnedObjects(pluginId: string): WeakSet<object> {
  let owned = pluginOwnedObjects.get(pluginId);
  if (!owned) {
    owned = new WeakSet();
    pluginOwnedObjects.set(pluginId, owned);
  }
  return owned;
}

function getOwnedLanguages(pluginId: string): Set<string> {
  let owned = pluginOwnedLanguages.get(pluginId);
  if (!owned) {
    owned = new Set();
    pluginOwnedLanguages.set(pluginId, owned);
  }
  return owned;
}

function markOwned(pluginId: string, value: unknown) {
  if (value && typeof value === 'object') {
    getOwnedObjects(pluginId).add(value);
  }
}

function isInsidePluginContainer(node: unknown, pluginId: string): boolean {
  if (!(node instanceof Element) || !document.contains(node)) {
    return false;
  }
  for (let el: Element | null = node; el; el = el.parentElement) {
    if (el.getAttribute('data-plugin-sandbox') === pluginId) {
      return true;
    }
  }
  return false;
}

function isOwnedEditor(editor: monacoTypes.editor.IEditor, pluginId: string): boolean {
  if (getOwnedObjects(pluginId).has(editor)) {
    return true;
  }
  const container =
    'getContainerDomNode' in editor && typeof editor.getContainerDomNode === 'function'
      ? editor.getContainerDomNode()
      : undefined;
  return isInsidePluginContainer(container, pluginId);
}

function isOwnedModel(monaco: Monaco, model: unknown, pluginId: string): boolean {
  if (!model || typeof model !== 'object') {
    return false;
  }
  if (getOwnedObjects(pluginId).has(model)) {
    return true;
  }
  return monaco.editor.getEditors().some((editor) => editor.getModel() === model && isOwnedEditor(editor, pluginId));
}

function isModel(monaco: Monaco, value: unknown): value is monacoTypes.editor.ITextModel {
  return Boolean(value) && typeof value === 'object' && knownMonacoObjects.has(value as object) && isAnyModel(monaco, value);
}

function isAnyModel(monaco: Monaco, value: unknown): boolean {
  return monaco.editor.getModels().includes(value as monacoTypes.editor.ITextModel);
}

function isOwned(monaco: Monaco, value: MonacoObject, pluginId: string): boolean {
  if (isAnyModel(monaco, value)) {
    return isOwnedModel(monaco, value, pluginId);
  }
  return isOwnedEditor(value as monacoTypes.editor.IEditor, pluginId);
}

function trackMonacoObjects(monaco: Monaco) {
  if (trackedMonacoInstances.has(monaco)) {
    return;
  }
  trackedMonacoInstances.add(monaco);
  const track = (value: object | null | undefined) => {
    if (value) {
      knownMonacoObjects.add(value);
    }
  };
  monaco.editor.getModels().forEach(track);
  monaco.editor.getEditors().forEach(track);
  monaco.editor.getDiffEditors?.().forEach(track);
  monaco.editor.onDidCreateModel(track);
  monaco.editor.onDidCreateEditor(track);
  monaco.editor.onDidCreateDiffEditor?.(track);
}

/**
 * Replaces editor models, editors and objects that reference a model (e.g. undo stack
 * elements reachable through monaco internals) with an inert placeholder when they
 * belong to Grafana or another plugin. Must be cheap: it runs for every object that
 * crosses into a sandbox.
 */
export function distortMonacoObject(value: unknown, pluginId: string): unknown | undefined {
  const monaco = currentMonaco;
  if (!monaco || !value || typeof value !== 'object') {
    return undefined;
  }
  if (knownMonacoObjects.has(value)) {
    return isOwned(monaco, value as MonacoObject, pluginId) ? undefined : BLOCKED_MONACO_OBJECT;
  }
  let referencedModel: unknown;
  try {
    referencedModel = Object.getOwnPropertyDescriptor(value, 'model')?.value;
  } catch {
    return undefined;
  }
  if (referencedModel && typeof referencedModel === 'object' && knownMonacoObjects.has(referencedModel)) {
    return isOwnedModel(monaco, referencedModel, pluginId) ? undefined : BLOCKED_MONACO_OBJECT;
  }
  return undefined;
}

type MonacoDistortionMap = Map<unknown, (original: unknown, pluginMeta: { id: string }) => unknown>;

function filterListener<T>(
  listener: (event: T) => void,
  shouldForward: (event: T) => boolean
): (event: T) => void {
  return (event: T) => {
    if (shouldForward(event)) {
      listener(event);
    }
  };
}

function wrapLanguageProvider(monaco: Monaco, provider: unknown, pluginId: string): unknown {
  if (!provider || typeof provider !== 'object') {
    return provider;
  }
  const target = provider as Record<PropertyKey, unknown>;
  // A plain object target avoids proxy invariants on frozen or non-configurable providers.
  return new Proxy(
    {},
    {
      has: (_, key) => key in target,
      get: (_, key) => {
        const value = Reflect.get(target, key);
        if (typeof value !== 'function') {
          return value;
        }
        return (...args: unknown[]) => {
          if (isModel(monaco, args[0]) && !isOwnedModel(monaco, args[0], pluginId)) {
            return undefined;
          }
          return Reflect.apply(value, target, args);
        };
      },
    }
  );
}

/**
 * The page shares one monaco instance between Grafana's own editors (Explore, panel
 * editor, alerting) and every plugin. Sandboxed plugins may only see and change the
 * models and editors they created or that Grafana rendered inside their own
 * `data-plugin-sandbox` container.
 */
export function distortMonacoApis(monaco: Monaco, distortions: MonacoDistortionMap) {
  currentMonaco = monaco;
  trackMonacoObjects(monaco);
  const { editor, languages } = monaco;

  const createModel = editor.createModel;
  distortions.set(createModel, (_, meta) => {
    return (...args: Parameters<typeof createModel>) => {
      const model = createModel.apply(editor, args);
      markOwned(meta.id, model);
      return model;
    };
  });

  const create = editor.create;
  distortions.set(create, (_, meta) => {
    return (...args: Parameters<typeof create>) => {
      const instance = create.apply(editor, args);
      markOwned(meta.id, instance);
      markOwned(meta.id, instance.getModel());
      return instance;
    };
  });

  const createDiffEditor = editor.createDiffEditor;
  distortions.set(createDiffEditor, (_, meta) => {
    return (...args: Parameters<typeof createDiffEditor>) => {
      const instance = createDiffEditor.apply(editor, args);
      markOwned(meta.id, instance);
      return instance;
    };
  });

  const getModels = editor.getModels;
  distortions.set(getModels, (_, meta) => {
    return () => getModels.call(editor).filter((model) => isOwnedModel(monaco, model, meta.id));
  });

  const getModel = editor.getModel;
  distortions.set(getModel, (_, meta) => {
    return (...args: Parameters<typeof getModel>) => {
      const model = getModel.apply(editor, args);
      return model && isOwnedModel(monaco, model, meta.id) ? model : null;
    };
  });

  const getEditors = editor.getEditors;
  distortions.set(getEditors, (_, meta) => {
    return () => getEditors.call(editor).filter((instance) => isOwnedEditor(instance, meta.id));
  });

  const getDiffEditors = editor.getDiffEditors;
  if (getDiffEditors) {
    distortions.set(getDiffEditors, (_, meta) => {
      return () => getDiffEditors.call(editor).filter((instance) => isOwnedEditor(instance, meta.id));
    });
  }

  const getModelMarkers = editor.getModelMarkers;
  distortions.set(getModelMarkers, (_, meta) => {
    return (...args: Parameters<typeof getModelMarkers>) =>
      getModelMarkers
        .apply(editor, args)
        .filter((marker) => isOwnedModel(monaco, getModel.call(editor, marker.resource), meta.id));
  });

  const setModelMarkers = editor.setModelMarkers;
  distortions.set(setModelMarkers, (_, meta) => {
    return (...args: Parameters<typeof setModelMarkers>) => {
      if (isOwnedModel(monaco, args[0], meta.id)) {
        setModelMarkers.apply(editor, args);
      }
    };
  });

  const setModelLanguage = editor.setModelLanguage;
  distortions.set(setModelLanguage, (_, meta) => {
    return (...args: Parameters<typeof setModelLanguage>) => {
      if (isOwnedModel(monaco, args[0], meta.id)) {
        setModelLanguage.apply(editor, args);
      }
    };
  });

  const modelEvents = [editor.onDidCreateModel, editor.onWillDisposeModel] as const;
  for (const subscribe of modelEvents) {
    distortions.set(subscribe, (_, meta) => {
      return (listener: (model: monacoTypes.editor.ITextModel) => void) =>
        subscribe.call(
          editor,
          filterListener(listener, (model) => isOwnedModel(monaco, model, meta.id))
        );
    });
  }

  const onDidChangeModelLanguage = editor.onDidChangeModelLanguage;
  distortions.set(onDidChangeModelLanguage, (_, meta) => {
    return (listener: Parameters<typeof onDidChangeModelLanguage>[0]) =>
      onDidChangeModelLanguage.call(
        editor,
        filterListener(listener, (event) => isOwnedModel(monaco, event.model, meta.id))
      );
  });

  const editorEvents = [editor.onDidCreateEditor, editor.onDidCreateDiffEditor].filter(Boolean);
  for (const subscribe of editorEvents) {
    distortions.set(subscribe, (_, meta) => {
      return (listener: (instance: monacoTypes.editor.IEditor) => void) =>
        subscribe.call(
          editor,
          filterListener(listener, (instance) => isOwnedEditor(instance, meta.id))
        );
    });
  }

  const register = languages.register;
  distortions.set(register, (_, meta) => {
    return (...args: Parameters<typeof register>) => {
      const id = args[0]?.id;
      const exists = languages.getLanguages().some((language) => language.id === id);
      register.apply(languages, args);
      if (!exists && typeof id === 'string') {
        getOwnedLanguages(meta.id).add(id);
      }
    };
  });

  // Tokens providers receive raw line text of every model in the language, so they
  // are only allowed for languages the plugin registered itself.
  const tokenProviderSetters = [languages.setTokensProvider, languages.registerTokensProviderFactory].filter(Boolean);
  for (const setter of tokenProviderSetters) {
    distortions.set(setter, (_, meta) => {
      return (languageId: string, ...rest: unknown[]) => {
        if (!getOwnedLanguages(meta.id).has(languageId)) {
          throw new Error(`[sandbox] ${meta.id} cannot set a tokens provider for language "${languageId}"`);
        }
        return Reflect.apply(setter, languages, [languageId, ...rest]);
      };
    });
  }

  for (const [name, value] of Object.entries(languages)) {
    if (typeof value === 'function' && /^register\w*Provider$/.test(name)) {
      distortions.set(value, (_, meta) => {
        return (selector: unknown, provider: unknown, ...rest: unknown[]) =>
          Reflect.apply(value, languages, [selector, wrapLanguageProvider(monaco, provider, meta.id), ...rest]);
      });
    }
  }
}
