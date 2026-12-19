import { css } from '@emotion/css';
import Prism from 'prismjs';
import React, { Fragment, useMemo } from 'react';

import { type GrafanaTheme2 } from '@grafana/data';
import { Trans, t } from '@grafana/i18n';
import { EditorField, EditorFieldGroup, EditorRow } from '@grafana/plugin-ui';
import { Button, useStyles2 } from '@grafana/ui';

import 'prismjs/components/prism-kusto';
import 'prismjs/themes/prism-tomorrow.min.css';

interface KQLPreviewProps {
  query: string;
  hidden: boolean;
  setHidden: React.Dispatch<React.SetStateAction<boolean>>;
}

// Tokens are rendered as React elements so token names and contents are always escaped.
function renderTokens(content: Prism.TokenStream): React.ReactNode {
  if (typeof content === 'string') {
    return content;
  }
  if (Array.isArray(content)) {
    return content.map((token, index) => <Fragment key={index}>{renderTokens(token)}</Fragment>);
  }
  const aliases = content.alias ? (Array.isArray(content.alias) ? content.alias : [content.alias]) : [];
  return <span className={['token', content.type, ...aliases].join(' ')}>{renderTokens(content.content)}</span>;
}

const KQLPreview: React.FC<KQLPreviewProps> = ({ query, hidden, setHidden }) => {
  const styles = useStyles2(getStyles);

  const highlighted = useMemo(() => {
    const grammar = Prism.languages.kusto;
    return grammar ? renderTokens(Prism.tokenize(query, grammar)) : query;
  }, [query]);

  return (
    <EditorRow>
      <EditorFieldGroup>
        <EditorField label={t('components.kql-preview.label-query-preview', 'Query Preview')}>
          <>
            <Button hidden={!hidden} variant="secondary" onClick={() => setHidden(false)} size="sm">
              <Trans i18nKey="components.kql-preview.button-show">Show</Trans>
            </Button>
            <div className={styles.codeBlock} hidden={hidden}>
              <pre className={styles.code}>
                <code className="language-kusto">{highlighted}</code>
              </pre>
            </div>
            <Button hidden={hidden} variant="secondary" onClick={() => setHidden(true)} size="sm">
              <Trans i18nKey="components.kql-preview.button-hide">Hide</Trans>
            </Button>
          </>
        </EditorField>
      </EditorFieldGroup>
    </EditorRow>
  );
};

const getStyles = (theme: GrafanaTheme2) => {
  return {
    codeBlock: css({
      width: '100%',
      display: 'table',
      tableLayout: 'fixed',
    }),
    code: css({
      marginBottom: '4px',
    }),
  };
};

export default KQLPreview;
