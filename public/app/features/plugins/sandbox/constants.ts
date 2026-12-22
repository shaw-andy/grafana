export const forbiddenElements = ['iframe'];

// Elements that run code in the host page once connected to the document. Plugins may create them
// (webpack chunk loading creates scripts) but must never insert them into the DOM directly.
export const nonInsertableElements = [...forbiddenElements, 'script'];
