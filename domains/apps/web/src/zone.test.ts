import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  Builder, bytesToBase64, formatRawAddress, makeNextResolverRecord, makeSmcAddressRecord,
  parseRawAddress, serializeBoc, type Cell,
} from '@tos-domains/protocol';
import {
  MAX_AUCTION_START_TIME, MIN_AUCTION_START_TIME, checkedAuctionStartTime, resolveZone,
  rootFromConfigCell, zoneCollectionFromRootAnswer,
} from './zone.js';

const ROOT = `-1:${'11'.repeat(32)}`;
const COLLECTION = parseRawAddress(`0:${'5a'.repeat(32)}`);
const CHECKPOINT = { workchain: -1, seqno: 42, root_hash: 'root-a', file_hash: 'file-a' };
const START = 1_773_888_000;

const boc = (cell: Cell): string => bytesToBase64(serializeBoc(cell));
function bytesCell(byte: number, count: number): Cell {
  const b = new Builder();
  for (let i = 0; i < count; i++) b.storeUint(byte, 8);
  return b.endCell();
}

describe('root resolver from ConfigParam 4', () => {
  it('reads one 256-bit masterchain account id', () => {
    expect(rootFromConfigCell(bytesCell(0x11, 32))).toBe(ROOT);
  });
  it('refuses a value of any other shape', () => {
    expect(() => rootFromConfigCell(bytesCell(0x11, 31))).toThrow(/256-bit/);
    expect(() => rootFromConfigCell(bytesCell(0x11, 33))).toThrow(/256-bit/);
  });
});

describe('Collection from the root answer', () => {
  const delegation = makeNextResolverRecord(COLLECTION);
  it('takes the delegated resolver after the tos label', () => {
    expect(formatRawAddress(zoneCollectionFromRootAnswer(24, delegation))).toBe(formatRawAddress(COLLECTION));
  });
  it('refuses every answer that is not that delegation', () => {
    expect(() => zoneCollectionFromRootAnswer(0, null)).toThrow(/does not serve/);
    expect(() => zoneCollectionFromRootAnswer(24, null)).toThrow(/does not serve/);
    expect(() => zoneCollectionFromRootAnswer(32, delegation)).toThrow(/instead of delegating/);
    expect(() => zoneCollectionFromRootAnswer(16, delegation)).toThrow(/component boundary/);
    expect(() => zoneCollectionFromRootAnswer(24, makeSmcAddressRecord(COLLECTION))).toThrow(/not dns_next_resolver/);
  });
});

describe('auction start time reported by the Collection', () => {
  it('accepts the range the Collection accepts and nothing else', () => {
    expect(checkedAuctionStartTime(MIN_AUCTION_START_TIME)).toBe(MIN_AUCTION_START_TIME);
    expect(checkedAuctionStartTime(MAX_AUCTION_START_TIME)).toBe(MAX_AUCTION_START_TIME);
    expect(() => checkedAuctionStartTime(MIN_AUCTION_START_TIME - 1)).toThrow(/outside/);
    expect(() => checkedAuctionStartTime(MAX_AUCTION_START_TIME + 1)).toThrow(/outside/);
    expect(() => checkedAuctionStartTime(0)).toThrow(/outside/);
  });
});

type Call = { method: string; params: Record<string, unknown> };

/** A JSON-RPC endpoint scripted per method; `overrides` replaces single answers. */
function endpoint(overrides: Record<string, unknown> = {}): Call[] {
  const calls: Call[] = [];
  const answers: Record<string, unknown> = {
    getConfigParam: { result: { config: { bytes: boc(bytesCell(0x11, 32)) }, block_id: CHECKPOINT } },
    // as the node sends it: top of the stack first, so the record precedes the bit count
    dnsresolve: { result: { exit_code: 0, block_id: CHECKPOINT, stack: [['cell', { bytes: boc(makeNextResolverRecord(COLLECTION)) }], ['num', '24']] } },
    get_auction_start_time: { result: { exit_code: 0, block_id: CHECKPOINT, stack: [['num', String(START)]] } },
    ...overrides,
  };
  vi.stubGlobal('fetch', async (_url: string, init: { body: string }) => {
    const request = JSON.parse(init.body) as Call;
    calls.push(request);
    const key = request.method === 'runGetMethod' ? String(request.params.method) : request.method;
    return { ok: true, json: async () => answers[key] };
  });
  return calls;
}

describe('zone resolution against an endpoint', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('follows ConfigParam 4 and the root answer at one checkpoint', async () => {
    const calls = endpoint();
    const zone = await resolveZone('https://rpc.example');
    expect(zone.root).toBe(ROOT);
    expect(formatRawAddress(zone.collection)).toBe(formatRawAddress(COLLECTION));
    expect(zone.auctionStartTime).toBe(START);
    expect(calls.map((call) => call.params.address ?? call.method)).toEqual(['getConfigParam', ROOT, formatRawAddress(COLLECTION)]);
    // both get-methods are pinned to the block ConfigParam 4 was read at
    expect(calls.slice(1).map((call) => call.params.seqno)).toEqual([42, 42]);
    const query = (calls[1]?.params.stack as unknown[][])[0] as [string, { bytes: string }];
    const expected = new Builder();
    for (const byte of [0x74, 0x6f, 0x73, 0x00]) expected.storeUint(byte, 8);
    expect(query[1].bytes).toBe(boc(expected.endCell()));
  });

  it('has no Collection when ConfigParam 4 is absent', async () => {
    endpoint({ getConfigParam: { error: { message: 'CONFIG_PARAM_ABSENT' } } });
    await expect(resolveZone('https://rpc.example')).rejects.toThrow(/ConfigParam 4 could not be read/);
  });

  it('has no Collection when the root answer does not parse', async () => {
    endpoint({ dnsresolve: { result: { exit_code: 0, block_id: CHECKPOINT, stack: [['cell', { bytes: boc(bytesCell(0xde, 2)) }], ['num', '24']] } } });
    await expect(resolveZone('https://rpc.example')).rejects.toThrow(/unknown|tag|record/i);
  });

  it('refuses an answer read at another block', async () => {
    endpoint({ dnsresolve: { result: { exit_code: 0, block_id: { ...CHECKPOINT, root_hash: 'root-b' }, stack: [['cell', { bytes: boc(makeNextResolverRecord(COLLECTION)) }], ['num', '24']] } } });
    await expect(resolveZone('https://rpc.example')).rejects.toThrow(/another masterchain checkpoint/);
  });

  it('refuses a Collection that reports an impossible start time', async () => {
    endpoint({ get_auction_start_time: { result: { exit_code: 0, block_id: CHECKPOINT, stack: [['num', '0']] } } });
    await expect(resolveZone('https://rpc.example')).rejects.toThrow(/outside the accepted range/);
  });
});
