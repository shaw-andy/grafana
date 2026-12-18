import { useEffect, useRef } from 'react';

import { MIN_WIDTH_FOR_SPLIT_VIEW } from '../constants';

// jsdom does not layout, so the container cannot measure itself. Report a panel exactly as wide
// as the split-view threshold the product compares against, which is what mounts the top table.
export function useMeasure<T>() {
  const ref = useRef<T>(null);
  return [ref, { width: MIN_WIDTH_FOR_SPLIT_VIEW, height: 600 }] as const;
}

export function usePrevious<T>(value: T): T | undefined {
  const ref = useRef<T | undefined>(undefined);
  useEffect(() => {
    ref.current = value;
  });
  return ref.current;
}
