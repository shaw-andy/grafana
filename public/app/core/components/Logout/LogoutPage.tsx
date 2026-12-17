import { useEffect } from 'react';

import { submitLogout } from 'app/core/utils/logout';

export default function LogoutPage() {
  useEffect(() => {
    submitLogout();
  }, []);

  return null;
}
