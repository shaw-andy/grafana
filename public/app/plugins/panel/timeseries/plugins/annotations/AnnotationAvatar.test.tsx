import { render, screen } from '@testing-library/react';

import { config } from '@grafana/runtime';

import { AnnotationAvatar, getAnnotationAvatarSrc } from './AnnotationAvatar';

const avatarHash = '46d229b033af06a191ff2267bca9ae56';
// eslint-disable-next-line @grafana/no-restricted-img-srcs -- URL the backend returns when Gravatar is disabled
const defaultProfileImage = '/public/img/user_profile.png';

describe('AnnotationAvatar', () => {
  it('does not render when empty', () => {
    const { container } = render(<AnnotationAvatar src={undefined} />);
    expect(container).toBeEmptyDOMElement();
  });

  it('renders the Grafana avatar path', () => {
    render(<AnnotationAvatar src={`/avatar/${avatarHash}`} />);
    expect(screen.getByRole('img', { name: 'Annotation avatar' })).toHaveAttribute('src', `/avatar/${avatarHash}`);
  });

  it.each([
    ['javascript URL', "javascript:alert('pwned')"],
    ['same-origin route', '/logout'],
    ['external https URL', 'https://grafana.com/static/assets/img/grot-404.svg'],
  ])('does not render a %s', (_label, src) => {
    const { container } = render(<AnnotationAvatar src={src} />);
    expect(container).toBeEmptyDOMElement();
  });
});

describe('getAnnotationAvatarSrc', () => {
  const originalAppSubUrl = config.appSubUrl;

  afterEach(() => {
    config.appSubUrl = originalAppSubUrl;
  });

  it.each([
    ['relative avatar path', `/avatar/${avatarHash}`, `/avatar/${avatarHash}`],
    ['absolute same-origin avatar URL', `${window.location.origin}/avatar/${avatarHash}`, `/avatar/${avatarHash}`],
    ['avatar URL with a query string', `/avatar/${avatarHash}?s=512`, `/avatar/${avatarHash}`],
    ['default profile image', defaultProfileImage, defaultProfileImage],
  ])('allows a %s', (_label, src, expected) => {
    expect(getAnnotationAvatarSrc(src)).toBe(expected);
  });

  it.each([
    ['empty string', ''],
    ['javascript URL', 'javascript:void(0)'],
    ['data URL', 'data:image/svg+xml,<svg></svg>'],
    ['same-origin route', '/logout'],
    ['absolute same-origin route', `${window.location.origin}/logout`],
    ['https URL on the same host', `https://${window.location.host}/logout`],
    ['protocol-relative same-host route', `//${window.location.host}/logout`],
    ['path that traverses out of the avatar route', `/avatar/${avatarHash}/../../logout`],
    ['encoded traversal', `/avatar/..%2Flogout`],
    ['avatar path on another host', `https://gravatar.example/avatar/${avatarHash}`],
    ['API route under the avatar prefix', '/avatar/abc/logout'],
  ])('rejects a %s', (_label, src) => {
    expect(getAnnotationAvatarSrc(src)).toBeUndefined();
  });

  it('honours the app sub path', () => {
    config.appSubUrl = '/grafana';
    expect(getAnnotationAvatarSrc(`/grafana/avatar/${avatarHash}`)).toBe(`/grafana/avatar/${avatarHash}`);
    expect(getAnnotationAvatarSrc(`/grafana${defaultProfileImage}`)).toBe(`/grafana${defaultProfileImage}`);
    expect(getAnnotationAvatarSrc(`/avatar/${avatarHash}`)).toBeUndefined();
    expect(getAnnotationAvatarSrc('/grafana/logout')).toBeUndefined();
  });
});
