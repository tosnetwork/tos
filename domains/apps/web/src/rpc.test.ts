import { afterEach, describe, expect, it, vi } from 'vitest';
import { Builder, bytesToBase64, parseRawAddress, serializeBoc, storeAddress } from '@tos-domains/protocol';
import { inspectDomain, returnOrder, sameCheckpoint, stackAddress, stackBigInt, stackNumber } from './rpc.js';

describe('strict JSON-RPC stack parsing', () => {
  it('accepts named and compact TVM numbers', () => {
    expect(stackBigInt(['num', '0x69'])).toBe(105n);
    expect(stackBigInt({ '@type': 'tvm.stackEntryNumber', number: { number: '106' } })).toBe(106n);
  });

  it('rejects unsafe JavaScript-number conversion', () => {
    expect(() => stackNumber(['num', '9007199254740992'])).toThrow(/safe range/);
  });

  it('decodes an addr_std returned as a TVM slice', () => {
    const address = parseRawAddress(`0:${'ab'.repeat(32)}`);
    const cell = new Builder();
    storeAddress(cell, address);
    const entry = ['slice', { bytes: bytesToBase64(serializeBoc(cell.endCell())) }];
    expect(stackAddress(entry)).toBe(`0:${'ab'.repeat(32)}`);
  });

  it('recognizes addr_none without inventing an owner', () => {
    const none = new Builder().storeUint(0, 2).endCell();
    expect(stackAddress(['slice', { bytes: bytesToBase64(serializeBoc(none)) }])).toBeNull();
  });

  it('rejects a same-height checkpoint with different hashes', () => {
    const checkpoint = { workchain: -1, seqno: 42, root_hash: 'root-a', file_hash: 'file-a' };
    expect(sameCheckpoint({ ...checkpoint }, checkpoint)).toBe(true);
    expect(sameCheckpoint({ ...checkpoint, root_hash: 'root-b' }, checkpoint)).toBe(false);
    expect(sameCheckpoint({ ...checkpoint, file_hash: 'file-b' }, checkpoint)).toBe(false);
  });
});

describe('result stack order at the RPC boundary', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('turns the node\'s top-first stack into return order', () => {
    expect(returnOrder(['last', 'middle', 'first'])).toEqual(['first', 'middle', 'last']);
    expect(returnOrder([])).toEqual([]);
  });

  it('decodes Domain Item getters as the node sends them', async () => {
    const checkpoint = { workchain: -1, seqno: 42, root_hash: 'root-a', file_hash: 'file-a' };
    const slice = (raw: string): unknown => {
      const cell = new Builder();
      storeAddress(cell, parseRawAddress(raw));
      return ['slice', { bytes: bytesToBase64(serializeBoc(cell.endCell())) }];
    };
    const owner = `0:${'77'.repeat(32)}`;
    const bidder = `0:${'99'.repeat(32)}`;
    const collection = `0:${'5a'.repeat(32)}`;
    const content = ['cell', { bytes: bytesToBase64(serializeBoc(new Builder().endCell())) }];
    // Each stack is written top-first, the reverse of the order the method declares:
    //   get_nft_data          (init, index, collection, owner, content)
    //   get_auction_info      (max_bid_address, max_bid_amount, auction_end_time)
    //   get_last_fill_up_time (time)
    const wire: Record<string, unknown[]> = {
      get_nft_data: [content, slice(owner), slice(collection), ['num', '5'], ['num', '-1']],
      get_auction_info: [['num', '1800003600'], ['num', '2000000000'], slice(bidder)],
      get_last_fill_up_time: [['num', '1800000000']],
    };
    vi.stubGlobal('fetch', async (_url: string, init: { body: string }) => {
      const request = JSON.parse(init.body) as { params: { method: string } };
      return { ok: true, json: async () => ({ result: { exit_code: 0, block_id: checkpoint, stack: wire[request.params.method] } }) };
    });
    const snapshot = await inspectDomain({
      endpoint: 'https://rpc.example', collection: parseRawAddress(collection),
      itemCodeHash: new Uint8Array(32), itemCodeDepth: 12,
    }, 'alice');
    expect(snapshot.exists).toBe(true);
    expect(snapshot.owner).toBe(owner);
    expect(snapshot.lastFillUpTime).toBe(1_800_000_000);
    expect(snapshot.auction).toEqual({ maxBidAddress: bidder, maxBidAmount: 2_000_000_000n, auctionEndTime: 1_800_003_600 });
  });
});
