import { useEffect, useState } from 'react';

import { store } from '@grafana/data';
import { LS_PANEL_COPY_KEY, LS_ROW_COPY_KEY, LS_TAB_COPY_KEY } from 'app/core/constants';
import { getDashboardClipboardKey } from 'app/core/utils/dashboardClipboardKey';

export function useClipboardState() {
  const [hasCopiedPanel, setHasCopiedPanel] = useState(store.exists(getDashboardClipboardKey(LS_PANEL_COPY_KEY)));
  const [hasCopiedRow, setHasCopiedRow] = useState(store.exists(getDashboardClipboardKey(LS_ROW_COPY_KEY)));
  const [hasCopiedTab, setHasCopiedTab] = useState(store.exists(getDashboardClipboardKey(LS_TAB_COPY_KEY)));

  useEffect(() => {
    const unsubscribe = store.subscribe(getDashboardClipboardKey(LS_PANEL_COPY_KEY), () => {
      setHasCopiedPanel(store.exists(getDashboardClipboardKey(LS_PANEL_COPY_KEY)));
    });

    const unsubscribeRow = store.subscribe(getDashboardClipboardKey(LS_ROW_COPY_KEY), () => {
      setHasCopiedRow(store.exists(getDashboardClipboardKey(LS_ROW_COPY_KEY)));
    });

    const unsubscribeTab = store.subscribe(getDashboardClipboardKey(LS_TAB_COPY_KEY), () => {
      setHasCopiedTab(store.exists(getDashboardClipboardKey(LS_TAB_COPY_KEY)));
    });

    return () => {
      unsubscribe();
      unsubscribeRow();
      unsubscribeTab();
    };
  }, []);

  return {
    hasCopiedPanel,
    hasCopiedRow,
    hasCopiedTab,
  };
}
