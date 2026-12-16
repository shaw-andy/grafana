'use strict';
// Verbatim from @actions/github@6.0.0 lib/internal/utils.js getAuthString.
function getAuthString(token, options) {
    if (!token && !options.auth) {
        throw new Error('Parameter token or opts.auth is required');
    }
    else if (token && options.auth) {
        throw new Error('Parameters token and opts.auth may not both be specified');
    }
    return typeof options.auth === 'string' ? options.auth : `token ${token}`;
}
module.exports = { getAuthString };
