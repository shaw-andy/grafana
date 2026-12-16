import { useEffect, useMemo, useState } from 'react';

import { type LiveChannelAddress, isValidLiveChannelAddress } from '@grafana/data';
import { Trans, t } from '@grafana/i18n';
import { getBackendSrv, getGrafanaLiveSrv } from '@grafana/runtime';
import { Button } from '@grafana/ui';
import { CodeMirrorEditor } from '@grafana/ui/unstable';

import { MessagePublishMode } from './types';

interface Props {
  height: number;
  addr?: LiveChannelAddress;
  mode: MessagePublishMode;
  body?: string | object;
  onSave: (v: string | object) => void;
}

// The stream is joined onto a relative URL, so separators, dot segments or escapes
// would let a saved dashboard redirect the credentialed POST to another API route.
function isSinglePathSegment(stream: string): boolean {
  return stream.length > 0 && stream !== '.' && !stream.includes('..') && !/[\/\\%?#\u0000-\u001f\u007f]/.test(stream);
}

export function LivePublish({ height, mode, body, addr, onSave }: Props) {
  const txt = useMemo(() => {
    if (mode === MessagePublishMode.JSON) {
      return body ? JSON.stringify(body, null, 2) : '{ }';
    }
    return body == null ? '' : `${body}`;
  }, [mode, body]);
  const [draft, setDraft] = useState(txt);

  useEffect(() => setDraft(txt), [txt]);

  const doSave = (v: string) => {
    if (mode === MessagePublishMode.JSON) {
      onSave(JSON.parse(v));
    } else {
      onSave(v);
    }
  };

  const onPublishClicked = async () => {
    if (mode === MessagePublishMode.Influx) {
      if (addr?.scope !== 'stream') {
        alert('expected stream scope!');
        return;
      }
      if (!isSinglePathSegment(addr.stream)) {
        alert('invalid stream name');
        return;
      }
      return getBackendSrv().post(`api/live/push/${encodeURIComponent(addr.stream)}`, body, { validatePath: true });
    }

    if (!isValidLiveChannelAddress(addr)) {
      alert('invalid address');
      return;
    }

    const rsp = await getGrafanaLiveSrv().publish(addr, body);
    console.log('onPublishClicked (response from publish)', rsp);
  };

  return (
    <>
      <CodeMirrorEditor
        height={`${height - 32}px`}
        language={mode === MessagePublishMode.JSON ? 'json' : undefined}
        value={draft}
        onChange={setDraft}
        onBlur={doSave}
        onSave={doSave}
        aria-label={t('live.live-publish.message', 'Message to publish')}
      />
      <div style={{ height: 32 }}>
        <Button onClick={onPublishClicked}>
          <Trans i18nKey="live.live-publish.publish">Publish</Trans>
        </Button>
      </div>
    </>
  );
}
