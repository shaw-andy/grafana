import { css, cx } from '@emotion/css';

import { type GrafanaTheme2 } from '@grafana/data';
import { Icon, useStyles2 } from '@grafana/ui';

interface Props {
  message?: string;
  /** Positions the notice over the bottom right corner of the closest positioned ancestor */
  overlay?: boolean;
  className?: string;
}

export function RepeatLimitNotice({ message, overlay, className }: Props) {
  const styles = useStyles2(getStyles);

  if (!message) {
    return null;
  }

  return (
    <div className={cx(styles.notice, overlay && styles.overlay, className)} role="status">
      <Icon name="exclamation-triangle" size="sm" />
      <span>{message}</span>
    </div>
  );
}

const getStyles = (theme: GrafanaTheme2) => ({
  notice: css({
    display: 'flex',
    alignItems: 'center',
    gap: theme.spacing(1),
    padding: theme.spacing(0.5, 1),
    color: theme.colors.warning.text,
    fontSize: theme.typography.bodySmall.fontSize,
  }),
  overlay: css({
    position: 'absolute',
    right: 0,
    bottom: 0,
    zIndex: 1,
    background: theme.colors.background.primary,
    borderRadius: theme.shape.radius.default,
  }),
});
