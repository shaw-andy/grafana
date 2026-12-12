import { useCallback, useRef } from 'react';
import SVG, { type Props } from 'react-inlinesvg';

import { textUtil } from '@grafana/data';

import { svgStyleCleanup } from './utils';

type SanitizedSVGProps = Props & { cleanStyle?: boolean };

// The src can be any URL or inline document chosen by a dashboard editor, so nothing here may
// outlive the component: react-inlinesvg's request cache is module-level and never evicts, and a
// shared sanitizer cache would hold every document a dashboard ever produced.
export const SanitizedSVG = (props: SanitizedSVGProps) => {
  const { cleanStyle, ...inlineSvgProps } = props;
  const last = useRef<{ code: string; cleanStyle: boolean; clean: string } | undefined>(undefined);

  const preProcessor = useCallback(
    (code: string) => {
      const style = Boolean(cleanStyle);
      if (last.current && last.current.code === code && last.current.cleanStyle === style) {
        return last.current.clean;
      }
      const clean = style ? getCleanSVGAndStyle(code) : getCleanSVG(code);
      last.current = { code, cleanStyle: style, clean };
      return clean;
    },
    [cleanStyle]
  );

  return <SVG {...inlineSvgProps} cacheRequests={false} preProcessor={preProcessor} />;
};

function getCleanSVG(code: string): string {
  return textUtil.sanitizeSVGContent(code);
}

function getCleanSVGAndStyle(code: string): string {
  let clean = textUtil.sanitizeSVGContent(code);

  if (clean.indexOf('<style type="text/css">') > -1) {
    clean = svgStyleCleanup(clean);
  }

  return clean;
}
