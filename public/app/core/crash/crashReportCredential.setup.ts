class WorkerPolyfill {
  constructor(..._args: unknown[]) {}
  postMessage() {}
  addEventListener() {}
  removeEventListener() {}
  terminate() {}
}

class SharedWorkerPolyfill {
  port = {
    start() {},
    close() {},
    addEventListener() {},
    removeEventListener() {},
    postMessage() {},
  };
}

Object.defineProperty(window, 'Worker', { configurable: true, writable: true, value: WorkerPolyfill });
Object.defineProperty(window, 'SharedWorker', { configurable: true, writable: true, value: SharedWorkerPolyfill });
