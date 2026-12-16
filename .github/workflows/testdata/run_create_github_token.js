'use strict';

// Executes create_github_token.js from grafana/shared-workflows
// create-github-app-token@46f48da11e78ebdba7a8747ae456b11062fac83e.
// getIDToken follows @actions/core 1.10.1 OidcClient.getIDToken
// (packages/core/src/oidc-utils.js): read the request URL and request
// token from the environment, append &audience=, GET with a bearer
// credential, and return the JSON value field.

const fs = require('fs');
const script = require('./create_github_token.js');

async function getIDToken(audience) {
  const token = process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if (!token) {
    throw new Error('Unable to get ACTIONS_ID_TOKEN_REQUEST_TOKEN env variable');
  }
  const runtimeUrl = process.env.ACTIONS_ID_TOKEN_REQUEST_URL;
  if (!runtimeUrl) {
    throw new Error('Unable to get ACTIONS_ID_TOKEN_REQUEST_URL env variable');
  }
  let idTokenUrl = runtimeUrl;
  if (audience) {
    idTokenUrl = `${idTokenUrl}&audience=${encodeURIComponent(audience)}`;
  }
  const res = await fetch(idTokenUrl, {
    headers: {Authorization: `Bearer ${token}`},
  });
  if (!res.ok) {
    throw new Error(`Failed to get ID Token. \n \n        Error Code : ${res.status}\n \n        Error Message: ${await res.text()}`);
  }
  const body = await res.json();
  if (!body || !body.value) {
    throw new Error('Response json body do not have ID Token field');
  }
  return body.value;
}

const audience = process.argv[2];
let jwt = '';
const core = {
  getIDToken,
  setSecret() {},
  setOutput(name, value) {
    if (name === 'github-jwt') {
      jwt = value;
    }
  },
  setFailed(message) {
    console.error(message);
    process.exitCode = 1;
  },
  warning(message) {
    console.error(message);
  },
};

script({core, audience})
  .then(() => {
    if (!jwt) {
      console.error('create_github_token.js did not set github-jwt');
      process.exit(1);
    }
    fs.writeFileSync(process.env.GITHUB_JWT_OUT, jwt);
  })
  .catch((err) => {
    console.error(err && err.stack ? err.stack : err);
    process.exit(1);
  });
