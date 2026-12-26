import { css } from '@emotion/css';

import { type GrafanaTheme2 } from '@grafana/data';
import { config } from '@grafana/runtime';
import { useStyles2 } from '@grafana/ui';

interface Props {
  src: string | undefined;
}

const AVATAR_HASH = /^[0-9a-f]+$/i;

/**
 * Annotation frames can come from any query, so their avatar field is untrusted. Only the avatar
 * paths Grafana itself generates for users are rendered; any other same-origin path could hit a
 * state-changing GET route with the viewer's cookies, and an external image can redirect back to one.
 */
export function getAnnotationAvatarSrc(src: string | undefined): string | undefined {
  if (!src) {
    return undefined;
  }

  let url: URL;
  try {
    url = new URL(src, window.location.href);
  } catch {
    return undefined;
  }

  if (url.origin !== window.location.origin) {
    return undefined;
  }

  const appSubUrl = config.appSubUrl ?? '';
  const avatarPrefix = `${appSubUrl}/avatar/`;
  const { pathname } = url;

  if (pathname.startsWith(avatarPrefix) && AVATAR_HASH.test(pathname.slice(avatarPrefix.length))) {
    return pathname;
  }

  // eslint-disable-next-line @grafana/no-restricted-img-srcs -- matches the URL the backend returns when Gravatar is disabled
  if (pathname === `${appSubUrl}/public/img/user_profile.png`) {
    return pathname;
  }

  return undefined;
}

export function AnnotationAvatar({ src }: Props) {
  const styles = useStyles2(getStyles);
  const safeSrc = getAnnotationAvatarSrc(src);
  return safeSrc && <img className={styles.avatar} alt="Annotation avatar" src={safeSrc} />;
}

const getStyles = (theme: GrafanaTheme2) => {
  return {
    avatar: css({
      borderRadius: theme.shape.radius.circle,
      width: theme.spacing(4),
      height: theme.spacing(4),
      marginRight: theme.spacing(1),
    }),
  };
};
