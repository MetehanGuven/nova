import test from 'node:test';
import assert from 'node:assert/strict';
import { NovaApp } from '../src/app.js';
import { EngineResearchApi } from '../src/api/engine.js';
import { ApiError } from '../src/api/contract.js';
import { taskStatusText } from '../src/ui/views.js';
import { persistenceBatches } from '../src/chat_history.js';

test('bounded persistence keeps evidence, message order and active project without transient duplicates', () => {
  const messages = Array.from({length: 4}, (_, i) => ({id: 'm-'+i, role:'nova', text:'a', proposal:{source_acquisition:{document:'ü'.repeat(160000)}}}));
  const archive={projects:[{id:'p',name:'owned'}],activeId:'other',conversations:[
    {id:'c',projectId:'p',title:'source',updatedAt:'now',taskState:{messages,proposal:messages[0].proposal,result:{large:'unused'}}},
    {id:'other',projectId:null,title:'active',updatedAt:'now',taskState:{messages:[]}}]};
  const batches=persistenceBatches(archive);
  assert.ok(batches.length>2);
  const recovered=[];
  for (const b of batches) {
    assert.ok(new TextEncoder().encode(JSON.stringify({archive:b})).length <= 900000);
    assert.equal(b.activeId,'other');
    assert.ok(b.conversations.some(c=>c.id==='other'));
    for(const c of b.conversations) {
      assert.equal(c.taskState.proposal,undefined);
      c.taskState.messages.forEach((m,i)=>recovered[c.taskState.messageOffset+i]=m);
    }
  }
  assert.deepEqual(recovered,messages);
  assert.equal(archive.conversations[0].taskState.proposal,messages[0].proposal);
});

globalThis.localStorage = { getItem: () => null, setItem: () => {}, removeItem: () => {} };
NovaApp.prototype.render = function () {};

const proposal = { status: 'PROPOSED', capability: 'system.network_summary',
  proposal_id: 'prop-test', task_text: 'Kali IP adreslerini göster', explanation: 'fixed IP command' };
const result = { task_id: 'task-test', session_id: 's-kali-test', capability: proposal.capability,
  status: 'COMPLETED', exit_code: 0, duration_ms: 3, interfaces: [], stdout: 'eth0 UP 192.0.2.4/24',
  stderr: '', summary: 'IP addresses', completed_at: '2026-09-28T00:00:00Z' };

test('restored historical success cannot describe a newer unsupported or stale request', () => {
  const state = { isInterpreting: false, isExecuting: false, result, messages: [
    { role: 'nova', result },
    { role: 'nova', proposal: { ...proposal, status: 'UNSUPPORTED' }, proposalActionable: false },
  ] };
  assert.equal(taskStatusText(state), 'Bu istek yürütülmedi.');
  state.messages.at(-1).proposal.status = 'PROPOSED';
  assert.match(taskStatusText(state), /Önceki öneri yürütülemez/);
  state.isExecuting = true;
  state.executionPhase = 'Viewer bekleniyor; terminal başlamadı.';
  assert.equal(taskStatusText(state), state.executionPhase);
  state.isExecuting = false;
  state.messages.pop();
  assert.equal(taskStatusText(state), result.summary);
});

test('chat result stays in its project and opens Viewer with the returned task session', async () => {
  const calls = [];
  const api = {
    interpretTask: async (...args) => { calls.push(['interpret', ...args]); return proposal; },
    executeTask: async (...args) => { calls.push(['execute', ...args]); return result; },
    getSnapshot: async (session_id) => ({ research: { session_id } }),
    openKaliView: async (sid) => { calls.push(['viewer', sid]); return { status: 'VIEWER_READY', message: 'ready' }; },
  };
  const app = new NovaApp(api, {}, {}, {});
  app.createProject('Local lab');
  const chatId = app.archive.activeId;
  const projectId = app.archive.conversations.find(c => c.id === chatId).projectId;
  app.state.snapshot = { research: { session_id: 's-old-lab' } };
  await app.onInterpretTask(proposal.task_text);
  await app.onExecuteTask(proposal);
  await Promise.resolve();
  assert.deepEqual(calls[0], ['interpret', proposal.task_text, undefined, chatId]);
  assert.equal(calls[1][2], undefined);
  assert.deepEqual(calls[2], ['viewer', result.session_id]);
  const chat = app.archive.conversations.find(c => c.id === chatId);
  assert.equal(chat.projectId, projectId);
  assert.equal(chat.taskState.messages.at(-1).result.stdout, result.stdout);
  assert.equal(chat.taskState.messages.at(-1).proposalActionable, false);
});

test('bridge preserves named command arguments and engine errors', async () => {
  const calls = [];
  globalThis.__TAURI__ = { core: { invoke: async (command, args) => {
    calls.push({ command, args });
    return { status: 409, body: { error: { code: 'CONFLICT', message: 'Proposal already executed.', correlation_id: 'err-test' } } };
  } } };
  const api = new EngineResearchApi();
  await assert.rejects(api.executeTask(proposal.task_text, undefined, proposal.capability, true, 120, proposal.proposal_id),
    error => error instanceof ApiError && error.code === 'CONFLICT'
      && error.message === 'Proposal already executed.' && error.correlationId === 'err-test');
  assert.deepEqual(calls[0], { command: 'task_execute', args: {
    taskText: proposal.task_text, sessionId: null, capability: proposal.capability,
    approvalGranted: true, proposalId: proposal.proposal_id, keepVisible: 120, conversationId: null, messageId: null, kaliViewer: false, viewingMode: undefined,
  } });
  delete globalThis.__TAURI__;
});

test('reopened controller loads authoritative archive and cannot execute historical proposals', async () => {
  let executed = false;
  const restored = { projects: [{ id: 'p-restored', name: 'Saved project' }], activeId: 'c-restored', conversations: [{
    id: 'c-restored', projectId: 'p-restored', title: 'Saved chat', updatedAt: '2026-09-28T00:00:00Z',
    taskState: { taskText: '', isInterpreting: false, isExecuting: false, proposal: null, result,
      messages: [{ id: 'm-restored', role: 'nova', text: 'Real previous result', timestamp: '12:00:00',
        result, proposal: { ...proposal, proposal_id: undefined }, proposalActionable: false }] },
  }] };
  const app = new NovaApp({ loadChatArchive: async () => restored,
    executeTask: async () => { executed = true; return result; } }, {}, {}, {});
  await app.initializeHistory();
  assert.equal(app.state.taskState.messages[0].text, 'Real previous result');
  assert.equal(app.archive.projects[0].name, 'Saved project');
  await app.onExecuteTask(proposal);
  assert.equal(executed, false);
});

test('program task polls canonical result in the same message and project', async () => {
  const planned = { ...proposal, capability: 'program.research_campaign', proposal_id: 'prop-program' };
  const completed = { ...result, capability: planned.capability, task_id: 'task-program', report: 'Evidence report' };
  const calls = [];
  const app = new NovaApp({ interpretTask: async () => planned,
    executeTask: async (...args) => { calls.push(args); return { ...completed, status: 'RUNNING' }; },
    taskStatus: async id => { assert.equal(id, completed.task_id); return completed; },
    getSnapshot: async session_id => ({ research: { session_id } }),
    openKaliView: async () => { throw new Error('Program report should not open Kali Viewer'); },
  }, {}, {}, {});
  app.createProject('Program project');
  const cid = app.archive.activeId;
  await app.onInterpretTask('Local program link');
  const mid = app.state.taskState.messages.at(-1).id;
  await app.onExecuteTask(planned);
  assert.equal(calls[0][6], cid);
  assert.equal(calls[0][7], mid);
  assert.equal(calls[0][1], undefined);
  assert.equal(app.archive.activeId, cid);
  assert.equal(app.state.taskState.messages.at(-1).result.report, completed.report);
  assert.equal(app.state.taskState.messages.at(-1).proposalActionable, false);
  assert.equal(app.state.taskState.isExecuting, false);
});

test('changing chat clears old session controls and rejects its in-flight snapshot', async () => {
  let resolveSnapshot;
  const pending = new Promise(resolve => { resolveSnapshot = resolve; });
  const app = new NovaApp({ readActivity: async () => [], getSnapshot: async () => pending }, {}, {}, {});
  app.createProject('First');
  app.state.snapshot = { research: { session_id: 's-first' } };
  const poll = app.pollOnce();
  await Promise.resolve();
  app.newChat(null);
  assert.equal(app.state.snapshot, null);
  resolveSnapshot({ research: { session_id: 's-first' } });
  await poll;
  assert.equal(app.state.snapshot, null);
  assert.equal(app.state.activity.length, 0);
});

test('concurrent connection refresh loads and initializes SQLite history once', async () => {
  let release;
  const pending = new Promise(resolve => { release = resolve; });
  let loads = 0, saves = 0;
  const app = new NovaApp({ loadChatArchive: async () => { loads++; return pending; },
    saveChatArchive: async () => { saves++; } }, {}, {}, {});
  const first = app.initializeHistory();
  const second = app.initializeHistory();
  release(null);
  await Promise.all([first, second]);
  assert.equal(loads, 1);
  assert.equal(saves, 1);
  assert.equal(app.archive.conversations.length, 1);
});

test('Viewer wait is labelled as preparation and never as a running terminal', async () => {
  let release;
  const pending = new Promise(resolve => { release = resolve; });
  const app = new NovaApp({ interpretTask: async () => proposal, executeTask: async () => pending,
    getSnapshot: async session_id => ({ research: { session_id } }) }, {}, {}, {});
  await app.onInterpretTask(proposal.task_text);
  const execution = app.onExecuteTask(proposal);
  assert.match(app.state.taskState.executionPhase, /terminal henüz başlamadı/);
  app.taskProgress({ proposal_id: 'prop-foreign', stage: 'TERMINAL_STARTING' });
  assert.match(app.state.taskState.executionPhase, /terminal henüz başlamadı/);
  app.taskProgress({ proposal_id: proposal.proposal_id, stage: 'VIEWER_READY' });
  assert.match(app.state.taskState.executionPhase, /Terminal henüz başlatılmadı/);
  app.taskProgress({ proposal_id: proposal.proposal_id, stage: 'TERMINAL_STARTING' });
  assert.match(app.state.taskState.executionPhase, /canlı görüntü hazır/);
  release(result);
  await execution;
});

test('text decoding preserves option values and accessible button attributes', async () => {
  const { el } = await import('../src/ui/dom.js');
  const oldDocument = globalThis.document;
  globalThis.document = { createElement: () => ({ attrs: {}, setAttribute(k,v) { this.attrs[k]=v; }, appendChild() {} }) };
  try {
    const option = el('option', { text: 'Keşif &amp; sınırlar', attrs: { value: 'discovery' } });
    assert.equal(option.textContent, 'Keşif & sınırlar');
    assert.equal(option.attrs.value, 'discovery');
    const button = el('button', { text: 'İncele', attrs: { type: 'button', 'aria-label': 'Yeni plan' } });
    assert.equal(button.attrs['aria-label'], 'Yeni plan');
    assert.equal(button.attrs.type, 'button');
  } finally { globalThis.document = oldDocument; }
});

test('private file registration replaces the chat plan without execution or path persistence', async () => {
  const pending = {...proposal, capability:'program.research_campaign', status:'CLARIFICATION_REQUIRED'};
  const next = {...pending, status:'PROPOSED', proposal_id:'prop-new-import',
    account_setup:{authentication:'BEARER',accounts:['Owner','Other'],origin:'owned origin',
      status:'PENDING_LIVE_IDENTITY',notice:'Not verified'}};
  let executed=0, review;
  const app=new NovaApp({interpretTask:async()=>pending,
    operatorScope:async (...args)=>{review=args.at(-1);return {proposal_id:next.proposal_id,proposal:next};},
    executeTask:async()=>{executed++;throw new Error('Import must never execute');}}, {}, {}, {});
  app.createProject('Account setup');
  await app.onInterpretTask('Owned local program');
  await app.onOperatorScope(pending.proposal_id,[],{phase:'register_accounts',private_file:'/private/test/account-file'});
  assert.equal(review.phase,'register_accounts');
  assert.equal(executed,0);
  assert.equal(app.state.taskState.messages.at(-1).proposal.proposal_id,next.proposal_id);
  assert.equal(app.state.taskState.messages.at(-1).proposal.account_setup.status,'PENDING_LIVE_IDENTITY');
  assert.equal(app.state.taskState.messages.at(-1).proposalActionable,true);
  assert.ok(!JSON.stringify(app.archive).includes('/private/test/account-file'));
});
