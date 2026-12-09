/**
 * Locates the `.tos` zone from chain state.
 *
 * The Collection address is deployment data: it depends on the auction start
 * time the Collection was deployed with, so it cannot be compiled into the
 * application. The network names its Collection through ConfigParam 4 (the
 * root resolver) and the root's answer for the `.tos` zone; the start time is
 * read from that Collection. Everything is read at one masterchain checkpoint,
 * and any missing link is an error: there is no address to fall back to.
 */
import {
  Builder, CATEGORY_ALL, MAX_RESOLVER_HOPS, base64ToBytes, bytesToBase64, bytesToHex,
  formatRawAddress, parseBoc, serializeBoc, validateHop,
  type Cell, type RawAddress,
} from '@tos-domains/protocol';
import { TosRpc, sameCheckpoint, stackBigInt, stackNumber, type RpcBlockId } from './rpc.js';

/** The encoded query that asks a root resolver who serves `.tos`. */
export const TOS_ZONE_QUERY = new Uint8Array([0x74, 0x6f, 0x73, 0x00]);

/** Launch instants the Collection itself accepts (2020-01-01 to 2100-01-01 UTC). */
export const MIN_AUCTION_START_TIME = 1_577_836_800;
export const MAX_AUCTION_START_TIME = 4_102_444_800;

export interface Zone {
  root: string;
  collection: RawAddress;
  auctionStartTime: number;
  checkpoint: RpcBlockId;
}

/** The root resolver named by a ConfigParam 4 value cell: one 256-bit masterchain account id. */
export function rootFromConfigCell(cell: Cell): string {
  const slice = cell.beginParse();
  if (slice.remainingBits !== 256 || slice.remainingRefs !== 0) {
    throw new Error('ConfigParam 4 is not one 256-bit account id');
  }
  return `-1:${bytesToHex(slice.loadBytes(32))}`;
}

/**
 * The Collection a root resolver delegates `.tos` to, from its answer to
 * TOS_ZONE_QUERY: a next-resolver record after the `tos` label. Hop validation
 * only lets a partial answer stop at a component boundary, and the query has
 * exactly one, so a delegation always follows the whole label.
 */
export function zoneCollectionFromRootAnswer(usedBits: number, value: Cell | null): RawAddress {
  const outcome = validateHop(TOS_ZONE_QUERY, { usedBits, value }, MAX_RESOLVER_HOPS);
  if (outcome.kind === 'not-found') throw new Error('The root resolver does not serve the .tos zone');
  if (outcome.kind === 'terminal') {
    throw new Error('The root resolver answered the .tos zone itself instead of delegating it');
  }
  return outcome.nextResolver;
}

/** A start time the Collection could have been deployed with, or an error. */
export function checkedAuctionStartTime(value: number): number {
  if (!Number.isSafeInteger(value) || value < MIN_AUCTION_START_TIME || value > MAX_AUCTION_START_TIME) {
    throw new Error('The Collection reports an auction start time outside the accepted range');
  }
  return value;
}

function stackCell(entry: unknown): Cell | null {
  const object = entry as Record<string, unknown>;
  if (Array.isArray(entry) ? entry[0] === 'null' : object?.['@type'] === 'tvm.stackEntryNull') return null;
  const container = Array.isArray(entry) && entry[0] === 'cell' ? entry[1] : object?.cell;
  const bytes = String((container as Record<string, unknown>)?.bytes ?? '');
  if (!bytes) throw new Error('expected a TVM cell or null');
  return parseBoc(base64ToBytes(bytes));
}

type ConfigAnswer = { config?: { bytes?: string }; block_id?: RpcBlockId };

async function checkWalletNetwork(rpc: TosRpc, checkpoint: RpcBlockId, walletNetwork: string): Promise<void> {
  const identity = await rpc.call<ConfigAnswer>('getConfigParam', {
    config_id: 19, seqno: checkpoint.seqno, with_proof: true,
  });
  if (!identity.block_id || !sameCheckpoint(identity.block_id, checkpoint)) {
    throw new Error('ConfigParam 19 did not match the .tos masterchain checkpoint');
  }
  if (!identity.config?.bytes) throw new Error('The RPC omitted ConfigParam 19 (network ID)');
  const cell = parseBoc(base64ToBytes(identity.config.bytes)).beginParse();
  if (cell.remainingBits !== 32 || cell.remainingRefs !== 0) {
    throw new Error('ConfigParam 19 must contain one signed 32-bit network ID');
  }
  const network = BigInt.asIntN(32, cell.loadUint(32)).toString();
  if (network !== walletNetwork) {
    throw new Error(`RPC network ${network} differs from wallet network ${walletNetwork}. Check the RPC endpoint.`);
  }
}

/** Reads the current zone. For a payment, also binds that checkpoint to the wallet network. */
export async function resolveZone(endpoint: string, walletNetwork?: string): Promise<Zone> {
  const rpc = new TosRpc(endpoint);
  let answer: ConfigAnswer;
  try {
    answer = await rpc.call<ConfigAnswer>('getConfigParam', { config_id: 4, with_proof: true });
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(`ConfigParam 4 could not be read; .tos is not available on this network (${message})`);
  }
  const checkpoint = answer.block_id;
  if (!checkpoint || checkpoint.workchain !== -1 || !(checkpoint.seqno > 0) ||
      !checkpoint.root_hash || !checkpoint.file_hash) {
    throw new Error('ConfigParam 4 was returned without a masterchain checkpoint');
  }
  if (!answer.config?.bytes) throw new Error('ConfigParam 4 was returned without a value');
  const root = rootFromConfigCell(parseBoc(base64ToBytes(answer.config.bytes)));
  if (walletNetwork !== undefined) await checkWalletNetwork(rpc, checkpoint, walletNetwork);

  const query = new Builder();
  for (const byte of TOS_ZONE_QUERY) query.storeUint(byte, 8);
  const zone = await rpc.run(root, 'dnsresolve', checkpoint, [
    ['slice', { bytes: bytesToBase64(serializeBoc(query.endCell())) }],
    ['num', CATEGORY_ALL.toString()],
  ]);
  if (zone.exit_code !== 0 || zone.stack.length !== 2) {
    throw new Error('The root resolver did not answer the .tos zone query');
  }
  const collection = zoneCollectionFromRootAnswer(stackNumber(zone.stack[0]), stackCell(zone.stack[1]));

  const start = await rpc.run(formatRawAddress(collection), 'get_auction_start_time', checkpoint);
  if (start.exit_code !== 0 || start.stack.length !== 1) {
    throw new Error('The .tos Collection did not report its auction start time');
  }
  const auctionStartTime = checkedAuctionStartTime(Number(stackBigInt(start.stack[0])));
  return { root, collection, auctionStartTime, checkpoint };
}
