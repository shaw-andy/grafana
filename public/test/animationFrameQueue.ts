/**
 * JsonExplorer reads window.requestAnimationFrame once, when its module is first loaded.
 * Import this module before that one so the captured scheduler is the queue below.
 *
 * Each callback runs only after the previous callback returns. That is how the browser
 * runs animation frames: scheduling the next frame does not nest the next call.
 */
const queuedFrames: FrameRequestCallback[] = [];

window.requestAnimationFrame = (callback: FrameRequestCallback): number => {
  queuedFrames.push(callback);
  return queuedFrames.length;
};

export function drainAnimationFrames(limit = 200_000): number {
  let steps = 0;
  while (queuedFrames.length > 0 && steps < limit) {
    const callback = queuedFrames.shift();
    if (!callback) {
      break;
    }
    callback(steps);
    steps += 1;
  }
  return steps;
}
