// A Domain Item takes its auction start time from the Collection's deployment
// message, keeps it for life, and uses it for the first-auction duration and
// for the re-auction price after release. Nobody but the Collection can set it.
const {funcer} = require("./funcer");
const {
    makeStorageItemNonInit, makeStorageItem, makeStorageItemComplete, FC_ITEM, TOS,
    COLLECTION_ADDRESS, COLLECTION_ADDRESS2, OWNER_ADDRESS, USER_ADDRESS, YEAR, MONTH,
    AUCTION_START_DURATION, AUCTION_END_DURATION,
    AUCTION_START_TIME, AUCTION_START_TIME_EARLY
} = require("./utils");

const NOW = AUCTION_START_TIME + 1; // month 0 of the late start, month 7 of the early one

const duration = (months) =>
    AUCTION_START_DURATION - Math.floor((AUCTION_START_DURATION - AUCTION_END_DURATION) * Math.min(months, 12) / 12);

// floor(500e9 * 0.9^7) with the contract's per-step floor division ("alice" is five bytes)
const FIVE_CHAR_PRICE_AFTER_7_MONTHS = 239148450000;

const deployBody = (auctionStartTime) => [
    'Address', '0:' + OWNER_ADDRESS,
    'uint64', auctionStartTime,
    'cell', ['string', 'alice'],
];

const init = ({auctionStartTime, time, months}) => ({
    "time": time,
    "sender": '0:' + COLLECTION_ADDRESS,
    "amount": 1000 * TOS,
    "body": deployBody(auctionStartTime),
    "new_data": makeStorageItem({
        auctionEndTime: time + duration(months),
        lastFillUpTime: time,
        auctionStartTime,
    }),
    "out_msgs": [],
});

// an owned item whose renewal lapsed more than a year before NOW
const lapsed = (auctionStartTime) => makeStorageItemComplete({
    lastFillUpTime: NOW - YEAR - 1,
    auctionStartTime,
});

const release = ({auctionStartTime, amount, exitCode}) => {
    const msg = {
        "data": lapsed(auctionStartTime),
        "time": NOW,
        "sender": '0:' + USER_ADDRESS,
        "contract_balance": amount + 1 * TOS,
        "amount": amount,
        "body": ['uint32', 0x4ed14b65, 'uint64', 7],
        "exit_code": exitCode || 0,
    };
    if (exitCode) {
        msg.new_data = lapsed(auctionStartTime);
    } else {
        // re-auction: always seven days, and the item still names the start
        // time of the Collection that minted it
        msg.new_data = makeStorageItem({
            auctionEndTime: NOW + AUCTION_START_DURATION,
            lastFillUpTime: NOW,
            auctionStartTime,
            maxBidAmount: amount,
            maxBidAddress: USER_ADDRESS,
        });
        msg.out_msgs = [];
    }
    return msg;
};

funcer({'logVmOps': false, 'logFiftCode': false}, {
    'path': './func/',
    'fc': FC_ITEM,
    'data': makeStorageItemNonInit(),
    'in_msgs': [
        // ---- same instant, two start times: two first-auction durations ----
        init({auctionStartTime: AUCTION_START_TIME, time: NOW, months: 0}),
        init({auctionStartTime: AUCTION_START_TIME_EARLY, time: NOW, months: 7}),
        // month boundaries are counted from the start time the item was given
        init({auctionStartTime: AUCTION_START_TIME_EARLY, time: AUCTION_START_TIME_EARLY + MONTH - 1, months: 0}),
        init({auctionStartTime: AUCTION_START_TIME_EARLY, time: AUCTION_START_TIME_EARLY + MONTH, months: 1}),
        init({auctionStartTime: AUCTION_START_TIME_EARLY, time: AUCTION_START_TIME_EARLY + 30 * MONTH, months: 30}),

        // ---- a deployment message from anyone but the Collection sets nothing ----
        {
            "time": NOW,
            "sender": '0:' + USER_ADDRESS,
            "amount": 1000 * TOS,
            "body": deployBody(AUCTION_START_TIME_EARLY),
            "new_data": makeStorageItemNonInit(),
            "exit_code": 405,
        },
        { // another Collection's address is not this item's Collection either
            "time": NOW,
            "sender": '0:' + COLLECTION_ADDRESS2,
            "amount": 1000 * TOS,
            "body": deployBody(AUCTION_START_TIME_EARLY),
            "new_data": makeStorageItemNonInit(),
            "exit_code": 405,
        },
        { // a deployment message without the start time field does not initialize
            "time": NOW,
            "sender": '0:' + COLLECTION_ADDRESS,
            "amount": 1000 * TOS,
            "body": ['Address', '0:' + OWNER_ADDRESS, 'cell', ['string', 'alice']],
            "new_data": makeStorageItemNonInit(),
            "exit_code": 9,
        },

        // ---- once initialized, the start time cannot be replaced ----
        { // the same body from a stranger is not a deployment: unknown operation
            "data": lapsed(AUCTION_START_TIME),
            "time": NOW,
            "sender": '0:' + USER_ADDRESS,
            "amount": 1000 * TOS,
            "body": deployBody(AUCTION_START_TIME_EARLY),
            "new_data": lapsed(AUCTION_START_TIME),
            "exit_code": 0xffff,
        },
        { // from the Collection itself it is a duplicate registration: refunded, state untouched
            "data": lapsed(AUCTION_START_TIME),
            "time": NOW,
            "sender": '0:' + COLLECTION_ADDRESS,
            "amount": 1000 * TOS,
            "body": deployBody(AUCTION_START_TIME_EARLY),
            "new_data": lapsed(AUCTION_START_TIME),
            "out_msgs": [{
                "type": "Internal",
                "to": '0:' + OWNER_ADDRESS,
                "amount": 0,
                "sendMode": 64,
                "body": ['uint32', 0, 'uint64', 999],
            }],
        },

        // ---- closing a finished auction keeps the stored start time ----
        // a static-data request is the one operation that closes the auction
        // and writes the state exactly once
        {
            "data": makeStorageItem({auctionEndTime: NOW - 1, auctionStartTime: AUCTION_START_TIME_EARLY}),
            "time": NOW,
            "sender": '0:' + USER_ADDRESS,
            "contract_balance": 1000 * TOS,
            "amount": 1 * TOS,
            "body": ['uint32', 0x2fcb26a2, 'uint64', 5],
            "new_data": makeStorageItemComplete({auctionStartTime: AUCTION_START_TIME_EARLY}),
            "out_msgs": [
                {
                    "type": "Internal",
                    "to": "0:" + COLLECTION_ADDRESS,
                    "amount": 998 * TOS,
                    "sendMode": 2,
                    "body": ["uint32", 0x370fec51, "uint64", 5],
                },
                {
                    "type": "Internal",
                    "to": "0:" + USER_ADDRESS,
                    "amount": 0,
                    "sendMode": 64,
                    "body": [
                        "uint32", 0x8b771735,
                        "uint64", 5,
                        "uint256", "38930916800118655128984401856443062677799436388671332167772672007419684920584",
                        "Address", "0:" + COLLECTION_ADDRESS
                    ],
                },
            ],
        },

        // ---- release and re-auction use the stored start time ----
        // minted by the early Collection: seven months of decay apply
        release({auctionStartTime: AUCTION_START_TIME_EARLY, amount: FIVE_CHAR_PRICE_AFTER_7_MONTHS}),
        release({auctionStartTime: AUCTION_START_TIME_EARLY, amount: FIVE_CHAR_PRICE_AFTER_7_MONTHS - 1, exitCode: 407}),
        // minted by the late Collection: month zero, the full tier price
        release({auctionStartTime: AUCTION_START_TIME, amount: FIVE_CHAR_PRICE_AFTER_7_MONTHS, exitCode: 407}),
        release({auctionStartTime: AUCTION_START_TIME, amount: 500 * TOS - 1, exitCode: 407}),
        release({auctionStartTime: AUCTION_START_TIME, amount: 500 * TOS}),
    ],
    "get_methods": [
        {
            "name": "get_auction_start_time",
            "data": makeStorageItemNonInit(),
            "args": [],
            "output": [["int", 0]]
        },
        {
            "name": "get_auction_start_time",
            "data": lapsed(AUCTION_START_TIME),
            "args": [],
            "output": [["int", AUCTION_START_TIME]]
        },
        {
            "name": "get_auction_start_time",
            "data": makeStorageItem({auctionStartTime: AUCTION_START_TIME_EARLY}),
            "args": [],
            "output": [["int", AUCTION_START_TIME_EARLY]]
        },
    ],
});
