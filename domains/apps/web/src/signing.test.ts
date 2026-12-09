import { afterEach, expect, it, vi } from 'vitest';
import {
  Builder, bytesToBase64, deriveItemAddress, formatRawAddress, hexToBytes, makeNextResolverRecord,
  parseRawAddress, serializeBoc, storeAddress, type Cell,
} from '@tos-domains/protocol';
import config from './config.json';

const firstCollection = parseRawAddress(`0:${'aa'.repeat(32)}`);
const secondCollection = parseRawAddress(`0:${'bb'.repeat(32)}`);
const mainnet = '-239';
const boc = (cell: Cell) => bytesToBase64(serializeBoc(cell));

class ElementStub extends EventTarget {
  value = '';
  textContent = '';
  innerHTML = '';
  disabled = false;
  dataset = { action: 'register' };
  closest() { return this; }
  click() { this.dispatchEvent(new Event('click')); }
}

// Exercise the registrar's actual click handlers, RPC decoding and wallet adapter.
async function openRegistrar(network = -239, action: 'register' | 'bid' = 'register') {
  vi.resetModules();
  vi.useFakeTimers();
  const ids = ['inspect', 'actions', 'error', 'rpc', 'name', 'connect', 'account', 'result', 'pending'];
  const ui = Object.fromEntries(ids.map(id => [id, new ElementStub()]));
  ui.actions.dataset.action = action;
  vi.stubGlobal('document', { getElementById: (id: string) => ui[id] });
  vi.stubGlobal('localStorage', { getItem: () => null, setItem: vi.fn() });
  const account = { name: 'tos_addr', address: `0:${'11'.repeat(32)}`, network: mainnet };
  const send = vi.fn().mockResolvedValue({ boc: 'signed-in-test' });
  vi.stubGlobal('window', { tos: { provider: {
    restoreConnection: async () => ({ items: [account] }), sendTransaction: send,
  } } });
  const confirm = vi.fn((_message: string) => true);
  vi.stubGlobal('confirm', confirm);
  vi.stubGlobal('prompt', (_message: string, amount: string) => amount);

  const chain = {
    collection: firstCollection, height: 42, network, networkHash: 'root',
    networkCell: null as Cell | null,
  };
  const networkReads: Record<string, unknown>[] = [];
  vi.stubGlobal('fetch', async (_url: string, init: { body: string }) => {
    const { method, params } = JSON.parse(init.body);
    const block = { workchain: -1, seqno: chain.height, root_hash: 'root', file_hash: 'file' };
    let response;
    if (method === 'getConfigParam' && params.config_id === 4) {
      response = { result: { block_id: block, config: { bytes: boc(new Builder().storeUint(1, 256).endCell()) } } };
    } else if (method === 'getConfigParam' && params.config_id === 19) {
      networkReads.push(params);
      const cell = chain.networkCell ?? new Builder().storeInt(chain.network, 32).endCell();
      response = { result: { block_id: { ...block, root_hash: chain.networkHash }, config: { bytes: boc(cell) } } };
    } else if (params.method === 'dnsresolve') {
      const record = makeNextResolverRecord(chain.collection);
      response = { result: { block_id: block, exit_code: 0, stack: [['cell', { bytes: boc(record) }], ['num', '24']] } };
    } else if (params.method === 'get_auction_start_time') {
      response = { result: { block_id: block, exit_code: 0, stack: [['num', '1577836800']] } };
    } else if (action === 'bid') {
      const address = ['slice', { bytes: boc(storeAddress(new Builder(), chain.collection).endCell()) }];
      const stacks: Record<string, unknown[]> = {
        get_nft_data: [['cell', { bytes: boc(new Builder().endCell()) }], address, address, ['num', '1'], ['num', '-1']],
        get_auction_info: [['num', String(Math.floor(Date.now() / 1000) + 3600)], ['num', '2000000000'], address],
        get_last_fill_up_time: [['num', String(Math.floor(Date.now() / 1000))]],
      };
      if (!stacks[params.method]) throw new Error(`Unexpected Item getter: ${params.method}`);
      response = { result: { block_id: block, exit_code: 0, stack: stacks[params.method] } };
    } else if (params.method === 'get_nft_data') {
      response = { error: { message: 'account does not exist' } };
    } else {
      throw new Error(`Unexpected RPC request: ${init.body}`);
    }
    return { ok: true, json: async () => response };
  });

  await import('./main.js');
  ui.rpc.value = 'https://rpc.example';
  ui.name.value = 'alice.tos';
  ui.inspect.click();
  await vi.waitFor(() => expect(ui.result.innerHTML).toContain('alice.tos'));
  expect(ui.actions.innerHTML).toContain(`data-action="${action}"`);
  return { ui, chain, networkReads, confirm, send };
}

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

it('refuses to prepare a mainnet wallet payment using a testnet inspection', async () => {
  const { ui, confirm, send } = await openRegistrar(-3);
  ui.actions.click();
  await vi.waitFor(() => expect(ui.error.textContent).toMatch(/network/i));
  expect(confirm).not.toHaveBeenCalled();
  expect(send).not.toHaveBeenCalled();
});

it('refuses a Collection switch while the user is reviewing the amount', async () => {
  const { ui, chain, confirm, send } = await openRegistrar();
  confirm.mockImplementation(() => {
    chain.collection = secondCollection;
    chain.height++;
    return true;
  });
  ui.actions.click();
  await vi.waitFor(() => expect(ui.error.textContent).toMatch(/collection.*changed/i));
  expect(send).not.toHaveBeenCalled();
  expect(ui.actions.innerHTML).toBe('');

  // The new deployment requires a fresh inspection and its own confirmation.
  confirm.mockReturnValue(true);
  ui.inspect.click();
  await vi.waitFor(() => expect(ui.actions.innerHTML).toContain('data-action="register"'));
  ui.actions.click();
  await vi.waitFor(() => expect(send).toHaveBeenCalledTimes(1));
  expect(confirm.mock.lastCall?.[0]).toContain(formatRawAddress(secondCollection));
  expect(JSON.parse(send.mock.calls[0][0].params[0]).messages[0].address).toBe(formatRawAddress(secondCollection));
});

it.each([
  ['different network', /network -3 differs from wallet network -239/i],
  ['different block hash', /checkpoint/i],
  ['malformed network cell', /signed 32-bit/i],
] as const)(
  'stops before wallet handoff on a fresh read with a %s', async (change, error) => {
    const { ui, chain, confirm, send } = await openRegistrar();
    confirm.mockImplementation(() => {
      if (change === 'different network') chain.network = -3;
      if (change === 'different block hash') chain.networkHash = 'another-root';
      if (change === 'malformed network cell') {
        chain.networkCell = new Builder().storeInt(-239, 32).storeRef(new Builder().endCell()).endCell();
      }
      return true;
    });
    ui.actions.click();
    await vi.waitFor(() => expect(ui.error.textContent).toMatch(error));
    expect(send).not.toHaveBeenCalled();
  },
);

it('hands off an Item bid when a later mainnet block confirms the same deployment', async () => {
  const { ui, chain, confirm, networkReads, send } = await openRegistrar(-239, 'bid');
  confirm.mockImplementation(() => { chain.height++; return true; });
  ui.actions.click();
  await vi.waitFor(() => expect(send).toHaveBeenCalledTimes(1));
  expect(networkReads.map(read => [read.seqno, read.with_proof])).toEqual([[42, true], [43, true]]);
  const request = JSON.parse(send.mock.calls[0][0].params[0]);
  expect(request.network).toBe(mainnet);
  const item = deriveItemAddress({
    collection: firstCollection, itemCodeHash: hexToBytes(config.item_code_hash), itemCodeDepth: config.item_code_depth,
  }, 'alice');
  expect(request.messages[0].address).toBe(formatRawAddress(item));
});
