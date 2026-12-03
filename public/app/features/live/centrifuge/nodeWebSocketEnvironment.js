const JSDOMEnvironment = require('jest-environment-jsdom').default;

const nodeWebSocket = global.WebSocket;

// Jest's jsdom environment does not open a real socket. Centrifuge 5.7.4 passes
// its endpoint string to globalThis.WebSocket, and Node's WebSocket client sends
// that string's query on the HTTP upgrade. This environment keeps jsdom for
// window.location and installs that client so the handshake can be observed.
class NodeWebSocketEnvironment extends JSDOMEnvironment {
  async setup() {
    await super.setup();
    if (typeof nodeWebSocket !== 'function') {
      throw new Error('Node WebSocket client is not available');
    }
    this.global.WebSocket = nodeWebSocket;
  }
}

module.exports = NodeWebSocketEnvironment;
