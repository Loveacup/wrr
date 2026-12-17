// Launched only by `wrr research`. No shell, coding tools, provider credentials or timers.
import { createRequire } from 'node:module';
import { createInterface } from 'node:readline';
import { BACKGROUND_CONTEXT as context } from '@earendil-works/chord/context';
import { createModels } from '@earendil-works/pi-ai/models';
import { str } from '@earendil-works/pi-schema';
import { Harness, createRegistry, defineDoc, defineExtension, defineSignal, defineTask } from '@earendil-works/pi-durable';
import { openNodeSqliteStorage } from '@earendil-works/pi-durable/storage/sqlite/node';

if (createRequire(import.meta.url)('@earendil-works/pi-durable/package.json').version !== '1.10.0') {
  throw Error('Expected pi-durable 1.10.0');
}
const lines = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
const input = async () => JSON.parse((await lines.next()).value);
const { database, run, planner, instructions, cancel } = await input();
const resume = defineSignal({ name: 'wrr.resume', version: 1, schema: str() });
const progress = defineDoc({ kind: 'wrr.session', version: 1, scope: 'conversation', history: 'latest',
  fork: 'initial', initial: () => ({}), checkpointWhen: () => true });
const parked = Promise.withResolvers();

// Only references cross checkpoints. Rust rehydrates the original windows under the current grant.
// A crash between a Rust receipt and the corresponding Pi commit replays the same sequence number.
async function step(task, runtime, ctx) {
  const { phase, seq } = task.state.checkpoint;
  const agent = await runtime.agent(ctx);
  if (agent.model?.modelId !== planner || agent.instructions !== instructions || agent.tools.length) {
    throw Error('Research agent changed');
  }
  console.log(JSON.stringify({ phase, seq, run }));
  const { action, waiting, pause, terminal, continue_after_replay } = await input();
  const sleep = (pause || waiting) && !continue_after_replay;
  // A missing role parks exactly that phase. Only the planner selects the next research action.
  // The Rust broker retains arguments, authorizes calls, and commits receipts before replying.
  const next = waiting ? phase : phase === 'plan' ? action : 'plan';
  const checkpoint = { phase: next, seq: seq + 1 };
  await runtime.commit(() => {
    if (terminal) return { status: 'terminal', outcome: { status: 'completed', result: terminal } };
    if (sleep) return { status: 'sleeping', signals: [resume.key(String(seq + 1))], checkpoint };
    return { status: 'running', checkpoint };
  }, ctx);
  if (sleep || terminal) parked.resolve();
}
const research = defineTask({
  name: 'wrr.research', version: 1, initial: () => ({ phase: 'cards', seq: 0 }),
  phases: { cards: step, plan: step, search: step, read: step, judge: step, finish: step },
  abort: (_, runtime, ctx) => runtime.commit(() => ({ status: 'terminal', outcome: { status: 'aborted' } }), ctx),
});
const registry = createRegistry();
registry.install(defineExtension({ name: 'wrr', tasks: [research] }));
const h = await Harness.open(await openNodeSqliteStorage(database), {
  models: createModels(), registry, onReport: report => parked.reject(Error(report.kind)),
}, context);
try {
  const root = await h.root(context, { agent: { model: { provider: 'magpie', modelId: planner }, instructions, tools: [] } });
  const id = await root.commit(async tx => {
    const doc = await tx.doc(progress, root.id);
    if (!doc.run) {
      doc.run = run;
      doc.task = await tx.createTask(research, { run }, { ownership: { kind: 'conversation' } });
    }
    if (doc.run !== run) throw Error('Wrong research session');
    return doc.task;
  }, context);
  const { state } = await h.getTask(id, context);
  if (cancel) {
    await root.abort(context);
  } else if (state.status !== 'terminal') {
    if (state.status === 'sleeping') {
      const result = await h.signal(id, resume, String(state.checkpoint.seq), run, context);
      if (result !== 'delivered' && result !== 'duplicate') throw Error('Session closed');
    } else h.resume();
    await parked.promise;
  }
  const current = (await h.getTask(id, context)).state;
  if (current.status === 'terminal' && !['aborted', 'completed'].includes(current.outcome.status)) throw Error('Pi task failed');
  console.log(JSON.stringify({ settled: current.status, task: id, conversation: root.id }));
} finally {
  await h.close(context);
  process.stdin.destroy();
}
