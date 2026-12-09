// A Collection whose storage carries a start time that cannot be a launch
// instant performs no operation: every message that carries one, including the
// message that would deploy it, fails with 198. The accepted range is [2020-01-01, 2100-01-01] UTC.
const {funcer} = require("./funcer");
const {
    makeStorageCollection, FC_COLLECTION, TOS, USER_ADDRESS, AUCTION_START_TIME
} = require("./utils");

const MIN_START = 1577836800;
const MAX_START = 4102444800;

const fillUp = (auctionStartTime, exitCode) => ({
    "data": makeStorageCollection({auctionStartTime}),
    "time": MAX_START + 10,
    "sender": '0:' + USER_ADDRESS,
    "amount": 10 * TOS,
    "body": ['uint32', 0x370fec51],
    "new_data": makeStorageCollection({auctionStartTime}),
    "exit_code": exitCode,
});

const register = (auctionStartTime, exitCode) => ({
    "data": makeStorageCollection({auctionStartTime}),
    "time": MAX_START + 10,
    "sender": '0:' + USER_ADDRESS,
    "amount": 1000 * TOS,
    "body": ['uint32', 0, 'string', 'alice'],
    "new_data": makeStorageCollection({auctionStartTime}),
    "exit_code": exitCode,
});

// storage with a field after the start time
const withTrailingBit = () => makeStorageCollection({}).concat(['uint1', 1]);
// storage that stops before the start time
const withoutStartTime = () => makeStorageCollection({}).slice(0, -2);

funcer({'logVmOps': false, 'logFiftCode': false}, {
    'path': './func/',
    'fc': FC_COLLECTION,
    'data': makeStorageCollection({}),
    'in_msgs': [
        // zero: the field was never set
        fillUp(0, 198),
        register(0, 198),
        // one second outside either bound
        fillUp(MIN_START - 1, 198),
        register(MIN_START - 1, 198),
        fillUp(MAX_START + 1, 198),
        register(MAX_START + 1, 198),
        // milliseconds written where seconds are expected
        fillUp(AUCTION_START_TIME * 1000, 198),
        register(AUCTION_START_TIME * 1000, 198),
        // both bounds are themselves accepted
        fillUp(MIN_START, 0),
        register(MIN_START, 0),
        fillUp(MAX_START, 0),
        register(MAX_START, 0),
        // malformed storage fails in the loader, before any operation
        {
            "data": withTrailingBit(),
            "time": AUCTION_START_TIME + 1,
            "sender": '0:' + USER_ADDRESS,
            "amount": 10 * TOS,
            "body": ['uint32', 0x370fec51],
            "exit_code": 9,
        },
        {
            "data": withoutStartTime(),
            "time": AUCTION_START_TIME + 1,
            "sender": '0:' + USER_ADDRESS,
            "amount": 10 * TOS,
            "body": ['uint32', 0x370fec51],
            "exit_code": 9,
        },
    ],
});
