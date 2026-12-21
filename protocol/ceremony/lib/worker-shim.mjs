// Stands in for the `web-worker` package in the single-file bundle.
//
// `web-worker` starts a thread by loading its own file again. Inside a
// bundle that file is the whole contributor script, so every thread would
// run the script from the top. ffjavascript only ever starts workers from a
// `data:` URL of self-contained code and only uses the calls below, so this
// runs that code in a `worker_threads` worker directly.
import { Worker as NodeWorker } from "node:worker_threads";

const BOOTSTRAP = `
const { parentPort } = require("node:worker_threads");
const self = globalThis;
self.self = self;
self.postMessage = (message, transfer) => parentPort.postMessage(message, transfer);
self.close = () => process.exit(0);
parentPort.on("message", (data) => { if (self.onmessage) self.onmessage({ data }); });
`;

export default class Worker {
  constructor(source) {
    const prefix = "data:application/javascript;base64,";
    if (typeof source !== "string" || !source.startsWith(prefix)) {
      throw new Error("worker-shim: only base64 data: URL workers are supported");
    }
    const code = Buffer.from(source.slice(prefix.length), "base64").toString("utf8");
    this.worker = new NodeWorker(`${BOOTSTRAP}\n${code}`, { eval: true });
  }
  addEventListener(type, listener) {
    this.worker.on(type, (value) => listener(type === "message" ? { data: value } : value));
  }
  postMessage(message, transfer) {
    this.worker.postMessage(message, transfer);
  }
  terminate() {
    return this.worker.terminate();
  }
}
